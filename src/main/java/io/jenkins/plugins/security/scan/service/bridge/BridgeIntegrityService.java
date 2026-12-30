package io.jenkins.plugins.security.scan.service.bridge;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import hudson.FilePath;
import hudson.model.TaskListener;
import hudson.remoting.VirtualChannel;
import io.jenkins.plugins.security.scan.exception.PluginExceptionHandler;
import io.jenkins.plugins.security.scan.global.ApplicationConstants;
import io.jenkins.plugins.security.scan.global.ErrorCode;
import io.jenkins.plugins.security.scan.global.LoggerWrapper;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;
import jenkins.MasterToSlaveFileCallable;

public class BridgeIntegrityService {
    private static final ObjectMapper OBJECT_MAPPER = new ObjectMapper();
    private static final Pattern SHA256_PATTERN = Pattern.compile("[a-fA-F0-9]{64}");

    private final LoggerWrapper logger;
    private final String signingPublicKeyPem;

    public BridgeIntegrityService(TaskListener listener) {
        this(listener, ApplicationConstants.BRIDGE_CLI_SIGNING_PUBLIC_KEY_PEM);
    }

    public BridgeIntegrityService(TaskListener listener, String signingPublicKeyPem) {
        this.logger = new LoggerWrapper(listener);
        this.signingPublicKeyPem = signingPublicKeyPem == null ? "" : signingPublicKeyPem;
    }

    public void ensureConfigured() throws PluginExceptionHandler {
        if (signingPublicKeyPem.trim().isEmpty()) {
            throw integrityFailure("the trusted ECDSA signing public key is not configured");
        }
        try {
            getTrustedSigningKey(signingPublicKeyPem);
        } catch (GeneralSecurityException e) {
            throw integrityFailure("the trusted ECDSA P-256 signing public key is invalid");
        }
    }

    public void verifyArchiveSignature(FilePath archivePath) throws PluginExceptionHandler {
        ensureConfigured();
        FilePath parentDirectory = archivePath.getParent();
        if (parentDirectory == null) {
            throw integrityFailure("the archive has no parent directory");
        }
        FilePath signaturePath = signaturePath(archivePath);
        verifyDetachedSignature(parentDirectory, archivePath, signaturePath, "archive");
    }

    public void verifyExtractedBundle(FilePath bundleDirectory) throws PluginExceptionHandler {
        List<ManifestFile> manifestFiles = readAndVerifyManifest(bundleDirectory);
        for (ManifestFile manifestFile : manifestFiles) {
            verifyFileHash(bundleDirectory, manifestFile);
        }
    }

    public void verifyExecutableBeforeRun(FilePath bundleDirectory, String executableRelativePath)
            throws PluginExceptionHandler {
        String normalizedExecutablePath = normalizeManifestPath(executableRelativePath);
        List<ManifestFile> manifestFiles = readAndVerifyManifest(bundleDirectory);
        ManifestFile executableEntry = manifestFiles.stream()
                .filter(file -> file.path.equals(normalizedExecutablePath))
                .findFirst()
                .orElseThrow(() -> integrityFailure(
                        "the executable is not listed in the signed manifest: " + executableRelativePath));
        verifyFileHash(bundleDirectory, executableEntry);
    }

    private List<ManifestFile> readAndVerifyManifest(FilePath bundleDirectory) throws PluginExceptionHandler {
        ensureConfigured();
        FilePath manifestPath = childPath(bundleDirectory, ApplicationConstants.BRIDGE_MANIFEST_FILE_NAME);
        FilePath manifestSignaturePath = signaturePath(manifestPath);
        byte[] manifestBytes = readBoundedFile(
                bundleDirectory, manifestPath, ApplicationConstants.BRIDGE_MANIFEST_MAX_SIZE_BYTES, "manifest");
        verifyDetachedSignatureBytes(bundleDirectory, manifestBytes, manifestSignaturePath, "manifest");
        JsonNode root;
        try {
            root = OBJECT_MAPPER.readTree(manifestBytes);
        } catch (IOException e) {
            throw integrityFailure("the signed manifest is not valid JSON");
        }

        JsonNode entries = root == null ? null : root.get("files");
        if (root == null || !root.isObject() || entries == null || !entries.isArray() || entries.size() == 0) {
            throw integrityFailure("the signed manifest must contain a non-empty files array");
        }

        List<ManifestFile> manifestFiles = new ArrayList<>();
        Set<String> seenPaths = new HashSet<>();
        for (JsonNode entry : entries) {
            if (!entry.isObject()
                    || entry.get("path") == null
                    || !entry.get("path").isTextual()
                    || entry.get("sha256") == null
                    || !entry.get("sha256").isTextual()) {
                throw integrityFailure("the signed manifest contains an invalid file entry");
            }

            String normalizedPath = normalizeManifestPath(entry.get("path").textValue());
            if (normalizedPath.equals(ApplicationConstants.BRIDGE_MANIFEST_FILE_NAME)
                    || normalizedPath.equals(ApplicationConstants.BRIDGE_MANIFEST_FILE_NAME
                            + ApplicationConstants.BRIDGE_SIGNATURE_FILE_EXTENSION)
                    || !seenPaths.add(normalizedPath.toLowerCase(Locale.ROOT))) {
                throw integrityFailure("the signed manifest contains a duplicate or reserved path");
            }

            String sha256 = entry.get("sha256").textValue();
            if (!SHA256_PATTERN.matcher(sha256).matches()) {
                throw integrityFailure("the signed manifest contains an invalid SHA-256 digest");
            }
            manifestFiles.add(new ManifestFile(normalizedPath, sha256.toLowerCase(Locale.ROOT)));
        }
        return manifestFiles;
    }

    private void verifyFileHash(FilePath bundleDirectory, ManifestFile manifestFile) throws PluginExceptionHandler {
        FilePath file = childPath(bundleDirectory, manifestFile.path);
        ensureRegularFileWithin(bundleDirectory, file, manifestFile.path);
        try (InputStream input = file.read()) {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) {
                digest.update(buffer, 0, read);
            }
            if (!manifestFile.sha256.equals(toHex(digest.digest()))) {
                throw integrityFailure("SHA-256 mismatch for " + manifestFile.path);
            }
        } catch (IOException | InterruptedException | GeneralSecurityException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw integrityFailure("could not verify " + manifestFile.path);
        }
    }

    private void verifyDetachedSignature(
            FilePath rootDirectory, FilePath signedFile, FilePath signatureFile, String description)
            throws PluginExceptionHandler {
        ensureRegularFileWithin(rootDirectory, signedFile, description);
        ensureRegularFileWithin(rootDirectory, signatureFile, description + " signature");
        byte[] signatureBytes = readBoundedFile(
                rootDirectory, signatureFile, ApplicationConstants.BRIDGE_SIGNATURE_MAX_SIZE_BYTES, "signature");
        try (InputStream input = signedFile.read()) {
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(getTrustedSigningKey(signingPublicKeyPem));
            byte[] buffer = new byte[8192];
            int read;
            while ((read = input.read(buffer)) != -1) {
                verifier.update(buffer, 0, read);
            }
            if (!verifier.verify(signatureBytes)) {
                throw integrityFailure("the " + description + " signature is invalid");
            }
        } catch (IOException | InterruptedException | GeneralSecurityException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw integrityFailure("could not verify the " + description + " signature");
        }
    }

    private void verifyDetachedSignatureBytes(
            FilePath rootDirectory, byte[] signedBytes, FilePath signatureFile, String description)
            throws PluginExceptionHandler {
        ensureRegularFileWithin(rootDirectory, signatureFile, description + " signature");
        byte[] signatureBytes = readBoundedFile(
                rootDirectory, signatureFile, ApplicationConstants.BRIDGE_SIGNATURE_MAX_SIZE_BYTES, "signature");

        try {
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(getTrustedSigningKey(signingPublicKeyPem));
            verifier.update(signedBytes);
            if (!verifier.verify(signatureBytes)) {
                throw integrityFailure("the " + description + " signature is invalid");
            }
        } catch (GeneralSecurityException e) {
            throw integrityFailure("could not verify the " + description + " signature");
        }
    }

    private byte[] readBoundedFile(FilePath rootDirectory, FilePath file, int maximumBytes, String description)
            throws PluginExceptionHandler {
        ensureRegularFileWithin(rootDirectory, file, description);
        try (InputStream input = file.read();
                ByteArrayOutputStream output = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[8192];
            int read;
            int totalBytes = 0;
            while ((read = input.read(buffer)) != -1) {
                totalBytes += read;
                if (totalBytes > maximumBytes) {
                    throw integrityFailure("the " + description + " exceeds the permitted size");
                }
                output.write(buffer, 0, read);
            }
            return output.toByteArray();
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw integrityFailure("could not read the " + description);
        }
    }

    private void ensureRegularFileWithin(FilePath rootDirectory, FilePath file, String description)
            throws PluginExceptionHandler {
        try {
            if (!file.act(new RegularFileWithinDirectory(rootDirectory.getRemote()))) {
                throw integrityFailure("the " + description + " is missing, not a regular file, or outside the bundle");
            }
        } catch (IOException | InterruptedException e) {
            if (e instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            throw integrityFailure("could not access the " + description);
        }
    }

    private FilePath signaturePath(FilePath filePath) throws PluginExceptionHandler {
        FilePath signature =
                filePath.sibling(filePath.getName() + ApplicationConstants.BRIDGE_SIGNATURE_FILE_EXTENSION);
        if (signature == null) {
            throw integrityFailure("the signature location for " + filePath.getName() + " cannot be determined");
        }
        return signature;
    }

    private FilePath childPath(FilePath rootDirectory, String relativePath) throws PluginExceptionHandler {
        return rootDirectory.child(relativePath);
    }

    private String normalizeManifestPath(String inputPath) throws PluginExceptionHandler {
        if (inputPath == null) {
            throw integrityFailure("the signed manifest contains an invalid path");
        }
        String normalizedSeparators = inputPath.replace('\\', '/');
        if (normalizedSeparators.isEmpty()
                || normalizedSeparators.indexOf('\0') >= 0
                || normalizedSeparators.startsWith("/")
                || normalizedSeparators.matches("^[a-zA-Z]:.*")) {
            throw integrityFailure("the signed manifest contains an invalid path");
        }

        String[] components = normalizedSeparators.split("/", -1);
        for (String component : components) {
            if (component.isEmpty() || component.equals(".") || component.equals("..")) {
                throw integrityFailure("the signed manifest contains an invalid path");
            }
        }
        return String.join("/", components);
    }

    private static PublicKey getTrustedSigningKey(String publicKeyPem) throws GeneralSecurityException {
        String encodedKey = publicKeyPem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] keyBytes;
        try {
            keyBytes = Base64.getDecoder().decode(encodedKey);
        } catch (IllegalArgumentException e) {
            throw new GeneralSecurityException("Invalid signing public key encoding", e);
        }

        PublicKey publicKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(keyBytes));
        if (!(publicKey instanceof ECPublicKey) || !isP256(((ECPublicKey) publicKey).getParams())) {
            throw new GeneralSecurityException("Expected an ECDSA P-256 signing key");
        }
        return publicKey;
    }

    private static boolean isP256(ECParameterSpec actualParameters) throws GeneralSecurityException {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec expectedParameters = parameters.getParameterSpec(ECParameterSpec.class);
        return actualParameters.getCurve().equals(expectedParameters.getCurve())
                && actualParameters.getGenerator().equals(expectedParameters.getGenerator())
                && actualParameters.getOrder().equals(expectedParameters.getOrder())
                && actualParameters.getCofactor() == expectedParameters.getCofactor();
    }

    private static String toHex(byte[] bytes) {
        char[] digits = "0123456789abcdef".toCharArray();
        char[] result = new char[bytes.length * 2];
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            result[i * 2] = digits[value >>> 4];
            result[i * 2 + 1] = digits[value & 0x0f];
        }
        return new String(result);
    }

    private PluginExceptionHandler integrityFailure(String message) {
        logger.error(
                ApplicationConstants.FEDRAMP_BRIDGE_INTEGRITY_FAILED,
                ErrorCode.FEDRAMP_BRIDGE_INTEGRITY_FAILED,
                message);
        return new PluginExceptionHandler(ErrorCode.FEDRAMP_BRIDGE_INTEGRITY_FAILED, message);
    }

    private static final class ManifestFile {
        private final String path;
        private final String sha256;

        private ManifestFile(String path, String sha256) {
            this.path = path;
            this.sha256 = sha256;
        }
    }

    private static final class RegularFileWithinDirectory extends MasterToSlaveFileCallable<Boolean> {
        private static final long serialVersionUID = 1L;
        private final String rootPath;

        private RegularFileWithinDirectory(String rootPath) {
            this.rootPath = rootPath;
        }

        @Override
        public Boolean invoke(File file, VirtualChannel channel) throws IOException {
            Path filePath = file.toPath();
            if (Files.isSymbolicLink(filePath) || !Files.isRegularFile(filePath, LinkOption.NOFOLLOW_LINKS)) {
                return false;
            }
            Path canonicalRoot = Paths.get(rootPath).toRealPath();
            Path canonicalFile = filePath.toRealPath();
            return !canonicalFile.equals(canonicalRoot) && canonicalFile.startsWith(canonicalRoot);
        }
    }
}
