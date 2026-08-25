import { isSandboxS3BucketArn } from "./config";
import { createLambdaInvocationPolicy } from "./lambdaPermission";

/**
 * `INTEGRATION-001` permits only same-account sandbox S3 buckets to invoke Lambda.
 */
export const allowS3LambdaInvocation = createLambdaInvocationPolicy({
    name: "integration-001-allow-s3-lambda-invocation",
    description: "S3 Lambda permissions must use a sandbox bucket and function.",
    principal: "s3.amazonaws.com",
    ruleId: "INTEGRATION-001",
    validateSourceArn: isSandboxS3BucketArn,
});
