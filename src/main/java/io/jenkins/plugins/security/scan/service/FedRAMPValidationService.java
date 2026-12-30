package io.jenkins.plugins.security.scan.service;

import hudson.model.TaskListener;
import io.jenkins.plugins.security.scan.global.ApplicationConstants;
import io.jenkins.plugins.security.scan.global.ErrorCode;
import io.jenkins.plugins.security.scan.global.LoggerWrapper;
import io.jenkins.plugins.security.scan.global.Utility;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public class FedRAMPValidationService {
    private final LoggerWrapper logger;

    public FedRAMPValidationService(TaskListener listener) {
        this.logger = new LoggerWrapper(listener);
    }

    public static boolean isFedRAMPModeEnabled(Map<String, Object> scanParameters) {
        return Boolean.TRUE.equals(scanParameters.get(ApplicationConstants.FEDRAMP_MODE_KEY));
    }

    public List<Integer> validate(Map<String, Object> scanParameters) {
        List<Integer> errorCodes = new ArrayList<>();
        if (!isFedRAMPModeEnabled(scanParameters)) {
            return errorCodes;
        }

        validateBridgeUrl(scanParameters, errorCodes);

        if (errorCodes.isEmpty()) {
            logger.info(ApplicationConstants.FEDRAMP_MODE_ENABLED);
        }
        return errorCodes;
    }

    private void validateBridgeUrl(Map<String, Object> scanParameters, List<Integer> errorCodes) {
        String bridgeDownloadUrl = Objects.toString(scanParameters.get(ApplicationConstants.BRIDGECLI_DOWNLOAD_URL), "")
                .trim();

        if (Utility.isStringNullOrBlank(bridgeDownloadUrl)) {
            return;
        }

        URI uri = parseUri(bridgeDownloadUrl);
        if (uri == null
                || !isHttps(uri)
                || !ApplicationConstants.FEDRAMP_BRIDGE_ALLOWED_HOST.equalsIgnoreCase(uri.getHost())
                || uri.getPath() == null
                || !uri.getPath().contains(ApplicationConstants.BRIDGE_CLI_FIPS_BUNDLE_NAME)) {
            logger.error(
                    ApplicationConstants.FEDRAMP_BRIDGE_URL_NOT_ALLOWED,
                    ErrorCode.FEDRAMP_BRIDGE_URL_INVALID,
                    ApplicationConstants.FEDRAMP_BRIDGE_ALLOWED_HOST,
                    ApplicationConstants.BRIDGE_CLI_FIPS_BUNDLE_NAME);
            errorCodes.add(ErrorCode.FEDRAMP_BRIDGE_URL_INVALID);
        }
    }

    private static URI parseUri(String url) {
        try {
            return new URI(url);
        } catch (URISyntaxException e) {
            return null;
        }
    }

    private static boolean isHttps(URI uri) {
        return "https".equalsIgnoreCase(uri.getScheme());
    }
}
