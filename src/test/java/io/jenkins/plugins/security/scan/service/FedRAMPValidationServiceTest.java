package io.jenkins.plugins.security.scan.service;

import static org.junit.jupiter.api.Assertions.*;

import hudson.model.TaskListener;
import io.jenkins.plugins.security.scan.global.ApplicationConstants;
import io.jenkins.plugins.security.scan.global.ErrorCode;
import java.io.PrintStream;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

public class FedRAMPValidationServiceTest {
    private FedRAMPValidationService fedRAMPValidationService;
    private final TaskListener listenerMock = Mockito.mock(TaskListener.class);
    private final Map<String, Object> scanParameters = new HashMap<>();

    private static final String VALID_BRIDGE_URL =
            ApplicationConstants.BRIDGE_ARTIFACTORY_URL_FIPS + "/3.7.0/bridge-cli-fips-bundle-3.7.0-linux64.zip";

    @BeforeEach
    void setUp() {
        Mockito.when(listenerMock.getLogger()).thenReturn(Mockito.mock(PrintStream.class));
        fedRAMPValidationService = new FedRAMPValidationService(listenerMock);
        scanParameters.put(ApplicationConstants.FEDRAMP_MODE_KEY, true);
    }

    @Test
    void validateReturnsNoErrorsWhenFedRAMPModeIsDisabledTest() {
        scanParameters.put(ApplicationConstants.FEDRAMP_MODE_KEY, false);
        scanParameters.put(ApplicationConstants.POLARIS_SERVER_URL_KEY, "https://polaris.example.com");

        assertTrue(fedRAMPValidationService.validate(scanParameters).isEmpty());
    }

    @Test
    void validateReturnsNoErrorsWhenFedRAMPModeIsUnsetTest() {
        scanParameters.remove(ApplicationConstants.FEDRAMP_MODE_KEY);

        assertTrue(fedRAMPValidationService.validate(scanParameters).isEmpty());
    }

    @Test
    void polarisServerUrlIsNotValidatedInFedRAMPModeTest() {
        scanParameters.put(ApplicationConstants.POLARIS_SERVER_URL_KEY, "not-a-fedramp-url");

        assertTrue(fedRAMPValidationService.validate(scanParameters).isEmpty());
    }

    @Test
    void missingPolarisServerUrlIsAcceptedInFedRAMPModeTest() {
        assertTrue(fedRAMPValidationService.validate(scanParameters).isEmpty());
    }

    @Test
    void validBridgeUrlTest() {
        scanParameters.put(ApplicationConstants.BRIDGECLI_DOWNLOAD_URL, VALID_BRIDGE_URL);

        assertTrue(fedRAMPValidationService.validate(scanParameters).isEmpty());
    }

    @Test
    void invalidBridgeHostTest() {
        scanParameters.put(ApplicationConstants.BRIDGECLI_DOWNLOAD_URL, "https://evil.com/bridge-cli-fips-bundle.zip");

        assertEquals(List.of(ErrorCode.FEDRAMP_BRIDGE_URL_INVALID), fedRAMPValidationService.validate(scanParameters));
    }

    @Test
    void bridgePathWithoutFipsBundleTest() {
        scanParameters.put(
                ApplicationConstants.BRIDGECLI_DOWNLOAD_URL,
                ApplicationConstants.BRIDGE_ARTIFACTORY_URL + "/3.7.0/bridge-cli-bundle-3.7.0-linux64.zip");

        assertEquals(List.of(ErrorCode.FEDRAMP_BRIDGE_URL_INVALID), fedRAMPValidationService.validate(scanParameters));
    }

    @Test
    void invalidBridgeUrlIsRejectedRegardlessOfPolarisUrlTest() {
        scanParameters.put(ApplicationConstants.BRIDGECLI_DOWNLOAD_URL, "https://evil.com/bridge-cli-fips-bundle.zip");

        assertEquals(List.of(ErrorCode.FEDRAMP_BRIDGE_URL_INVALID), fedRAMPValidationService.validate(scanParameters));
    }

    @Test
    void isFedRAMPModeEnabledTest() {
        assertTrue(FedRAMPValidationService.isFedRAMPModeEnabled(scanParameters));

        scanParameters.put(ApplicationConstants.FEDRAMP_MODE_KEY, false);
        assertFalse(FedRAMPValidationService.isFedRAMPModeEnabled(scanParameters));

        scanParameters.remove(ApplicationConstants.FEDRAMP_MODE_KEY);
        assertFalse(FedRAMPValidationService.isFedRAMPModeEnabled(scanParameters));
    }
}
