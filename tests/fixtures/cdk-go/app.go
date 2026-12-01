package main

import (
	"github.com/aws/aws-cdk-go/awscdk/v2"
	"github.com/aws/aws-cdk-go/awscdk/v2/awss3"
	"github.com/aws/jsii-runtime-go"
)

func main() {
	defer jsii.Close()
	app := awscdk.NewApp(nil)
	stack := awscdk.NewStack(app, jsii.String("GoStack"), nil)
	// No public access block and no TLS policy: CF-S3-001 and CF-S3-005 fire.
	awss3.NewCfnBucket(stack, jsii.String("Data"), &awss3.CfnBucketProps{})
	app.Synth(nil)
}
