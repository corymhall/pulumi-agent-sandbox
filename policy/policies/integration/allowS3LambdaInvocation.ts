import { isSandboxS3BucketArn } from "./config";
import { createLambdaInvocationPolicy } from "./lambdaPermission";

/**
 * `INTEGRATION-001` permits only same-account sandbox S3 buckets to invoke Lambda.
 */
export const allowS3LambdaInvocation = createLambdaInvocationPolicy({
    name: "integration-001-allow-s3-lambda-invocation",
    description: "S3 Lambda permissions must use a sandbox bucket and function.",
    principal: "s3.amazonaws.com",
    remediationSteps:
        'Configure the Lambda permission with `action: "lambda:InvokeFunction"`, `principal: "s3.amazonaws.com"`, `sourceAccount` equal to `sandboxAccountId`, and `sourceArn` and the target Lambda function scoped to `sandboxNamePrefix` without wildcards.',
    ruleId: "INTEGRATION-001",
    validateSourceArn: isSandboxS3BucketArn,
});
