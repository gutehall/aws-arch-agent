package com.example;

import software.amazon.awscdk.Stack;
import software.amazon.awscdk.services.s3.CfnBucket;

public final class App {
    public static void main(final String[] args) {
        software.amazon.awscdk.App app = new software.amazon.awscdk.App();
        Stack stack = new Stack(app, "JavaStack");
        // No public access block and no TLS policy: CF-S3-001 and CF-S3-005 fire.
        new CfnBucket(stack, "Data");
        app.synth();
    }
}
