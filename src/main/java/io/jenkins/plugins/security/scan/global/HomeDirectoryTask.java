package io.jenkins.plugins.security.scan.global;

import hudson.remoting.VirtualChannel;
import java.io.File;
import jenkins.MasterToSlaveFileCallable;

public class HomeDirectoryTask extends MasterToSlaveFileCallable<String> {
    private final String separator;
    private final String bundleName;

    public HomeDirectoryTask(String separator, String bundleName) {
        this.separator = separator;
        this.bundleName = bundleName;
    }

    @Override
    public String invoke(File f, VirtualChannel channel) {
        return System.getProperty("user.home").concat(separator).concat(bundleName);
    }
}
