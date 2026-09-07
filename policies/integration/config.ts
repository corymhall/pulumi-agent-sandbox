import type { PolicyConfigSchema } from "@pulumi/policy";

import type { ConfiguredValidationArgs } from "../configuredValidation";
import { primaryAwsRegion } from "../target/requireApprovedAwsRegions";

/**
 * Trusted account and naming scope for supported service integrations.
 */
export interface IntegrationConfig {
    /**
     * AWS account that owns every source and target resource.
     */
    readonly sandboxAccountId: string;
    /**
     * Required prefix for source and target resource names.
     */
    readonly sandboxNamePrefix: string;
}

/**
 * Shared configuration schema for supported service integrations.
 */
export const integrationConfigSchema: PolicyConfigSchema = {
    properties: {
        sandboxAccountId: { type: "string", pattern: "^[0-9]{12}$" },
        sandboxNamePrefix: { type: "string", minLength: 1 },
    },
    required: ["sandboxAccountId", "sandboxNamePrefix"],
};

/**
 * Escapes a trusted literal for use in a regular expression.
 */
function escapeRegExp(value: string): string {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * Reads trusted integration configuration for one policy evaluation.
 */
export function getIntegrationConfig(args: ConfiguredValidationArgs<IntegrationConfig>): IntegrationConfig {
    return args.getConfig();
}

/**
 * Returns whether a function name or ARN belongs to the sandbox naming scope.
 */
export function isSandboxLambdaFunction(value: unknown, config: IntegrationConfig): boolean {
    if (typeof value !== "string") {
        return false;
    }
    if (value.startsWith(config.sandboxNamePrefix)) {
        return true;
    }
    const account = escapeRegExp(config.sandboxAccountId);
    const prefix = escapeRegExp(config.sandboxNamePrefix);
    return new RegExp(`^arn:aws:lambda:${primaryAwsRegion}:${account}:function:${prefix}[^:]*(:[^:]+)?$`).test(value);
}

/**
 * Returns whether an ARN identifies a sandbox S3 bucket.
 */
export function isSandboxS3BucketArn(value: unknown, config: IntegrationConfig): boolean {
    if (typeof value !== "string") {
        return false;
    }
    return new RegExp(`^arn:aws:s3:::${escapeRegExp(config.sandboxNamePrefix)}[^/]*$`).test(value);
}

/**
 * Returns whether an ARN identifies a sandbox EventBridge rule.
 */
export function isSandboxEventRuleArn(value: unknown, config: IntegrationConfig): boolean {
    if (typeof value !== "string") {
        return false;
    }
    const account = escapeRegExp(config.sandboxAccountId);
    const prefix = escapeRegExp(config.sandboxNamePrefix);
    return new RegExp(`^arn:aws:events:${primaryAwsRegion}:${account}:rule/(?:[^/]+/)?${prefix}[^/]*$`).test(value);
}

/**
 * Returns whether an ARN identifies a sandbox SNS topic.
 */
export function isSandboxSnsTopicArn(value: string, config: IntegrationConfig): boolean {
    const account = escapeRegExp(config.sandboxAccountId);
    const prefix = escapeRegExp(config.sandboxNamePrefix);
    return new RegExp(`^arn:aws:sns:${primaryAwsRegion}:${account}:${prefix}[^:]*$`).test(value);
}

/**
 * Returns whether an ARN identifies a sandbox SQS queue.
 */
export function isSandboxSqsQueueArn(value: string, config: IntegrationConfig): boolean {
    const account = escapeRegExp(config.sandboxAccountId);
    const prefix = escapeRegExp(config.sandboxNamePrefix);
    return new RegExp(`^arn:aws:sqs:${primaryAwsRegion}:${account}:${prefix}[^:]*$`).test(value);
}

/**
 * Returns whether a queue URL identifies a sandbox SQS queue.
 */
export function isSandboxSqsQueueUrl(value: unknown, config: IntegrationConfig): boolean {
    if (typeof value !== "string") {
        return false;
    }
    const account = escapeRegExp(config.sandboxAccountId);
    const prefix = escapeRegExp(config.sandboxNamePrefix);
    return new RegExp(`^https://sqs\\.${primaryAwsRegion}\\.amazonaws\\.com/${account}/${prefix}[^/]*$`).test(value);
}
