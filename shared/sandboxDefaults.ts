/**
 * Approved AWS Regions permitted for agent sandbox providers and resources.
 */
export const approvedAwsRegions = ["us-east-2", "us-west-2", "us-east-1"] as const;

/**
 * Default IAM path prefix separating agent-managed roles, policies, and instance profiles.
 */
export const defaultSandboxIamPathPrefix = "/sandbox-agent/";

/**
 * Default resource-name prefix used by bounded service integration policies.
 */
export const defaultSandboxNamePrefix = "sandbox-";

/**
 * Default AWS service principals that agent-created IAM roles may trust.
 */
export const defaultAllowedServicePrincipals = [
    "lambda.amazonaws.com",
    "events.amazonaws.com",
    "ecs-tasks.amazonaws.com",
    "ecs.amazonaws.com",
    "ec2.amazonaws.com",
    "eks.amazonaws.com",
    "pods.eks.amazonaws.com",
    "batch.amazonaws.com",
    "build.apprunner.amazonaws.com",
    "tasks.apprunner.amazonaws.com",
    "s3.amazonaws.com",
    "sns.amazonaws.com",
] as const;

/**
 * Ordered list of all policy names exported by the `pulumi-agent-sandbox` pack.
 */
export const sandboxPolicyNames = [
    "exec-002-restrict-resource-packages",
    "exec-003-restrict-resource-types",
    "target-002-require-approved-aws-regions",
    "target-003-require-environment-aws-credentials",
    "target-004-deny-custom-aws-service-endpoints",
    "cred-006-deny-credential-producing-resources",
    "escape-011-require-same-stack-workload-roles",
    "iam-002-require-bounded-iam-resources",
    "iam-012-restrict-role-trust",
    "integration-001-allow-s3-lambda-invocation",
    "integration-002-allow-eventbridge-lambda-invocation",
    "integration-003-allow-sns-sqs-delivery",
    "iam-017-deny-unsupported-resource-policies",
] as const;
