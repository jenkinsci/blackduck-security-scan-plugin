package io.jenkins.plugins.security.scan.bridge;

import static org.junit.jupiter.api.Assertions.*;

import hudson.EnvVars;
import hudson.FilePath;
import hudson.model.TaskListener;
import io.jenkins.plugins.security.scan.global.ApplicationConstants;
import java.io.File;
import java.io.PrintStream;
import java.util.HashMap;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

public class BridgeDownloadManagerFedRAMPTest {
    private FilePath workspace;
    private final TaskListener listenerMock = Mockito.mock(TaskListener.class);
    private final EnvVars envVarsMock = Mockito.mock(EnvVars.class);
    private final Map<String, Object> fedRAMPScanParameters = new HashMap<>();
    private BridgeDownloadManager fedRAMPBridgeDownloadManager;

    @BeforeEach
    void setup() {
        workspace = new FilePath(new File(getHomeDirectory()));
        Mockito.when(listenerMock.getLogger()).thenReturn(Mockito.mock(PrintStream.class));
        fedRAMPScanParameters.put(ApplicationConstants.FEDRAMP_MODE_KEY, true);
        fedRAMPBridgeDownloadManager =
                new BridgeDownloadManager(workspace, listenerMock, envVarsMock, fedRAMPScanParameters);
    }

    @Test
    void standardVersionsKeyIsParsedWhenFedRAMPModeIsEnabledTest() {
        String versionFilePath = new File("src/test/resources/versions-fips.txt").getAbsolutePath();

        assertEquals("3.7.0", fedRAMPBridgeDownloadManager.getBridgeVersionFromVersionFile(versionFilePath));
    }

    @Test
    void standardVersionsKeyIsParsedFromStandardBundleInFedRAMPModeTest() {
        String versionFilePath = new File("src/test/resources/versions.txt").getAbsolutePath();

        assertEquals("3.0.0", fedRAMPBridgeDownloadManager.getBridgeVersionFromVersionFile(versionFilePath));
    }

    @Test
    void standardVersionsKeyIsParsedWhenFedRAMPModeIsDisabledTest() {
        BridgeDownloadManager standardBridgeDownloadManager =
                new BridgeDownloadManager(workspace, listenerMock, envVarsMock, new HashMap<>());
        String versionFilePath = new File("src/test/resources/versions.txt").getAbsolutePath();

        assertEquals("3.0.0", standardBridgeDownloadManager.getBridgeVersionFromVersionFile(versionFilePath));
    }

    @Test
    void isBridgeDownloadRequiredWhenInstalledVersionDiffersTest() {
        BridgeDownloadParameters bridgeDownloadParameters =
                new BridgeDownloadParameters(workspace, listenerMock, envVarsMock, fedRAMPScanParameters);
        bridgeDownloadParameters.setBridgeDownloadUrl(
                ApplicationConstants.BRIDGE_ARTIFACTORY_URL_FIPS + "/3.7.0/bridge-cli-fips-bundle-3.7.0-linux64.zip");
        bridgeDownloadParameters.setBridgeInstallationPath(new File("src/test/resources").getAbsolutePath());

        assertTrue(fedRAMPBridgeDownloadManager.isBridgeDownloadRequired(bridgeDownloadParameters));
    }

    private String getHomeDirectory() {
        return System.getProperty("user.home");
    }
}
