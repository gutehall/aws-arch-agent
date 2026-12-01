using Amazon.CDK;
using Amazon.CDK.AWS.S3;

var app = new App();
var stack = new Stack(app, "CSharpStack");
// No public access block and no TLS policy: CF-S3-001 and CF-S3-005 fire.
new CfnBucket(stack, "Data");
app.Synth();
