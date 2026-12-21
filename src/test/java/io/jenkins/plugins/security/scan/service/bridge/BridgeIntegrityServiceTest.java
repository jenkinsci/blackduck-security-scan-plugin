package io.jenkins.plugins.security.scan.service.bridge;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import hudson.FilePath;
import hudson.model.TaskListener;
import io.jenkins.plugins.security.scan.exception.PluginExceptionHandler;
import io.jenkins.plugins.security.scan.global.ApplicationConstants;
import io.jenkins.plugins.security.scan.global.ErrorCode;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.Mockito;

class BridgeIntegrityServiceTest {
    @TempDir
    Path tempDirectory;

    private BridgeIntegrityService integrityService;
    private KeyPair keyPair;

    @BeforeEach
    void setUp() throws Exception {
        TaskListener listener = Mockito.mock(TaskListener.class);
        Mockito.when(listener.getLogger()).thenReturn(Mockito.mock(PrintStream.class));

        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("EC");
        keyPairGenerator.initialize(new ECGenParameterSpec("secp256r1"));
        keyPair = keyPairGenerator.generateKeyPair();
        integrityService = new BridgeIntegrityService(listener, toPem(keyPair));
    }

    @Test
    void verifiesDetachedArchiveSignature() throws Exception {
        Path archive = tempDirectory.resolve("bridge.zip");
        byte[] archiveBytes = "archive".getBytes(StandardCharsets.UTF_8);
        Files.write(archive, archiveBytes);
        writeSignature(archive.resolveSibling("bridge.zip.sig"), archiveBytes);

        assertDoesNotThrow(() -> integrityService.verifyArchiveSignature(new FilePath(archive.toFile())));
    }

    @Test
    void rejectsTamperedArchive() throws Exception {
        Path archive = tempDirectory.resolve("bridge.zip");
        Files.write(archive, "original".getBytes(StandardCharsets.UTF_8));
        writeSignature(archive.resolveSibling("bridge.zip.sig"), "original".getBytes(StandardCharsets.UTF_8));
        Files.write(archive, "tampered".getBytes(StandardCharsets.UTF_8));

        PluginExceptionHandler exception = assertThrows(
                PluginExceptionHandler.class,
                () -> integrityService.verifyArchiveSignature(new FilePath(archive.toFile())));

        assertEquals(ErrorCode.FEDRAMP_BRIDGE_INTEGRITY_FAILED, exception.getCode());
    }

    @Test
    void verifiesSignedManifestAndExecutableHash() throws Exception {
        Path bundleDirectory = tempDirectory.resolve("bundle");
        Files.createDirectories(bundleDirectory);
        byte[] executableBytes = "bridge executable".getBytes(StandardCharsets.UTF_8);
        Files.write(bundleDirectory.resolve("bridge-cli"), executableBytes);
        writeSignedManifest(bundleDirectory, manifestFor("bridge-cli", sha256(executableBytes)));

        FilePath bundle = new FilePath(bundleDirectory.toFile());
        assertDoesNotThrow(() -> integrityService.verifyExtractedBundle(bundle));
        assertDoesNotThrow(() -> integrityService.verifyExecutableBeforeRun(bundle, "bridge-cli"));
    }

    @Test
    void rejectsExecutableTamperedAfterExtraction() throws Exception {
        Path bundleDirectory = tempDirectory.resolve("bundle");
        Files.createDirectories(bundleDirectory);
        byte[] executableBytes = "bridge executable".getBytes(StandardCharsets.UTF_8);
        Files.write(bundleDirectory.resolve("bridge-cli"), executableBytes);
        writeSignedManifest(bundleDirectory, manifestFor("bridge-cli", sha256(executableBytes)));
        Files.write(bundleDirectory.resolve("bridge-cli"), "tampered".getBytes(StandardCharsets.UTF_8));

        PluginExceptionHandler exception = assertThrows(
                PluginExceptionHandler.class,
                () -> integrityService.verifyExecutableBeforeRun(new FilePath(bundleDirectory.toFile()), "bridge-cli"));

        assertEquals(ErrorCode.FEDRAMP_BRIDGE_INTEGRITY_FAILED, exception.getCode());
    }

    @Test
    void rejectsManifestPathTraversal() throws Exception {
        Path bundleDirectory = tempDirectory.resolve("bundle");
        Files.createDirectories(bundleDirectory);
        writeSignedManifest(bundleDirectory, manifestFor("../outside", "0".repeat(64)));

        PluginExceptionHandler exception = assertThrows(
                PluginExceptionHandler.class,
                () -> integrityService.verifyExtractedBundle(new FilePath(bundleDirectory.toFile())));

        assertEquals(ErrorCode.FEDRAMP_BRIDGE_INTEGRITY_FAILED, exception.getCode());
    }

    @Test
    void failsClosedWhenTrustedPublicKeyIsNotConfigured() throws Exception {
        TaskListener listener = Mockito.mock(TaskListener.class);
        Mockito.when(listener.getLogger()).thenReturn(Mockito.mock(PrintStream.class));
        BridgeIntegrityService unconfiguredIntegrityService = new BridgeIntegrityService(listener, "");

        PluginExceptionHandler exception =
                assertThrows(PluginExceptionHandler.class, unconfiguredIntegrityService::ensureConfigured);

        assertEquals(ErrorCode.FEDRAMP_BRIDGE_INTEGRITY_FAILED, exception.getCode());
    }

    private void writeSignedManifest(Path bundleDirectory, byte[] manifestBytes) throws Exception {
        Path manifest = bundleDirectory.resolve(ApplicationConstants.BRIDGE_MANIFEST_FILE_NAME);
        Files.write(manifest, manifestBytes);
        writeSignature(
                bundleDirectory.resolve(ApplicationConstants.BRIDGE_MANIFEST_FILE_NAME
                        + ApplicationConstants.BRIDGE_SIGNATURE_FILE_EXTENSION),
                manifestBytes);
    }

    private void writeSignature(Path signaturePath, byte[] content) throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(keyPair.getPrivate());
        signer.update(content);
        Files.write(signaturePath, signer.sign());
    }

    private static byte[] manifestFor(String filePath, String sha256) {
        String json = String.format("{\"files\":[{\"path\":\"%s\",\"sha256\":\"%s\"}]}", filePath, sha256);
        return json.getBytes(StandardCharsets.UTF_8);
    }

    private static String sha256(byte[] content) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(content);
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte value : digest) {
            hex.append(String.format("%02x", value & 0xff));
        }
        return hex.toString();
    }

    private static String toPem(KeyPair keyPair) {
        String body = Base64.getMimeEncoder(64, new byte[] {'\n'})
                .encodeToString(keyPair.getPublic().getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + body + "\n-----END PUBLIC KEY-----";
    }
}
