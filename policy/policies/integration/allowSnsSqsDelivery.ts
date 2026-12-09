import type { ResourceValidationArgs, ResourceValidationPolicy } from "@pulumi/policy";

import type { ConfiguredValidationArgs, ConfiguredValidationPolicy } from "../configuredValidation";
import { PolicyDocumentError, type PolicyStatement, normalizePolicyDocument } from "../iam/policyDocument";
import { readOptionalProperty } from "../readProperty";
import {
    getIntegrationConfig,
    integrationConfigSchema,
    isSandboxSnsTopicArn,
    isSandboxSqsQueueArn,
    isSandboxSqsQueueUrl,
    type IntegrationConfig,
} from "./config";

/**
 * Provider-specific SQS policy and target properties.
 */
interface SqsPolicyAdapter {
    /**
     * Property that holds the IAM policy document.
     */
    readonly policyProperty: string;
    /**
     * Properties that hold a queue name or name prefix.
     */
    readonly queueNameProperties?: readonly string[];
    /**
     * Properties that hold one queue URL.
     */
    readonly queueUrlProperties?: readonly string[];
}

/**
 * SQS resource-policy adapters for both supported AWS providers.
 */
const sqsPolicyAdapterByResourceType: Readonly<Record<string, SqsPolicyAdapter>> = {
    "aws:sqs/queue:Queue": { policyProperty: "policy", queueNameProperties: ["name", "namePrefix"] },
    "aws:sqs/queuePolicy:QueuePolicy": { policyProperty: "policy", queueUrlProperties: ["queueUrl"] },
    "aws-native:sqs:QueueInlinePolicy": { policyProperty: "policyDocument", queueUrlProperties: ["queue"] },
};

/**
 * Returns whether a statement uses only the exact SNS service principal.
 */
function hasSnsServicePrincipal(statement: PolicyStatement): boolean {
    if (statement.hasNotPrincipal || typeof statement.principal !== "object") {
        return false;
    }
    const entries = Object.entries(statement.principal);
    const [entry] = entries;
    return (
        entries.length === 1 &&
        entry !== undefined &&
        entry[0] === "service" &&
        entry[1].length === 1 &&
        entry[1][0] === "sns.amazonaws.com"
    );
}

/**
 * Returns whether one source condition is present and all its values are approved.
 */
function hasApprovedCondition(
    statement: PolicyStatement,
    conditionKey: string,
    validateValue: (value: string) => boolean,
): boolean {
    let found = false;
    const allowedOperators = new Set(["arnequals", "arnlike", "stringequals", "stringlike"]);
    for (const [operator, conditions] of Object.entries(statement.condition ?? {})) {
        const values = conditions[conditionKey];
        if (!values) {
            continue;
        }
        found = true;
        if (!allowedOperators.has(operator) || values.length === 0 || !values.every(validateValue)) {
            return false;
        }
    }
    return found;
}

/**
 * Returns whether an Allow statement is one bounded SNS-to-SQS grant.
 */
function isApprovedSnsStatement(statement: PolicyStatement, config: IntegrationConfig): boolean {
    return (
        !statement.hasNotAction &&
        !statement.hasNotResource &&
        statement.actions?.length === 1 &&
        statement.actions[0]?.toLowerCase() === "sqs:sendmessage" &&
        statement.resources?.length !== 0 &&
        statement.resources?.every((resource) => isSandboxSqsQueueArn(resource, config)) === true &&
        hasSnsServicePrincipal(statement) &&
        hasApprovedCondition(statement, "aws:sourceaccount", (accountId) => accountId === config.sandboxAccountId) &&
        hasApprovedCondition(statement, "aws:sourcearn", (arn) => isSandboxSnsTopicArn(arn, config))
    );
}

/**
 * Returns whether the policy resource targets only queues in the sandbox naming scope.
 */
function hasApprovedQueueTargets(
    args: Pick<ResourceValidationArgs, "props">,
    adapter: SqsPolicyAdapter,
    config: IntegrationConfig,
): boolean {
    if (adapter.queueNameProperties) {
        const names = adapter.queueNameProperties
            .map((propertyName) => readOptionalProperty(args.props, propertyName))
            .filter((value) => value !== undefined);
        return (
            names.length > 0 &&
            names.every((value) => typeof value === "string" && value.startsWith(config.sandboxNamePrefix))
        );
    }

    return (adapter.queueUrlProperties ?? []).every((propertyName) => {
        const value = readOptionalProperty(args.props, propertyName);
        if (Array.isArray(value)) {
            return value.length > 0 && value.every((url) => isSandboxSqsQueueUrl(url, config));
        }
        return isSandboxSqsQueueUrl(value, config);
    });
}

/**
 * `INTEGRATION-003` permits only same-account sandbox SNS topics to send to SQS.
 */
export const allowSnsSqsDelivery: ConfiguredValidationPolicy<IntegrationConfig> = {
    name: "integration-003-allow-sns-sqs-delivery",
    description: "SQS resource policies must grant only bounded SNS delivery.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        'Ensure each `Allow` statement in the SQS queue policy grants only `Principal: { Service: "sns.amazonaws.com" }`, `Action: "sqs:SendMessage"`, the sandbox queue ARN, and `ArnEquals`/`StringEquals` conditions scoping `aws:SourceArn` (sandbox topic ARN) and `aws:SourceAccount` (`sandboxAccountId`).',
    configSchema: integrationConfigSchema,
    /**
     * Validates each supported inline or separate SQS resource policy.
     */
    validateResource: (args: ConfiguredValidationArgs<IntegrationConfig>, reportViolation) => {
        const adapter = sqsPolicyAdapterByResourceType[args.type];
        if (!adapter) {
            return;
        }
        const document = readOptionalProperty(args.props, adapter.policyProperty);
        if (document === undefined) {
            return;
        }

        const config = getIntegrationConfig(args);
        try {
            const normalized = normalizePolicyDocument(document);
            const allowStatements = normalized.statements.filter(
                (statement) => statement.effect?.toLowerCase() === "allow",
            );
            if (
                allowStatements.length === 0 ||
                !allowStatements.every((statement) => isApprovedSnsStatement(statement, config)) ||
                !hasApprovedQueueTargets(args, adapter, config)
            ) {
                reportViolation(
                    `INTEGRATION-003: Resource type '${args.type}' must grant only bounded sns.amazonaws.com SQS delivery.`,
                );
            }
        } catch (error) {
            if (!(error instanceof PolicyDocumentError)) {
                throw error;
            }
            reportViolation(`INTEGRATION-003: Resource type '${args.type}' has a malformed SQS resource policy.`);
        }
    },
} satisfies ResourceValidationPolicy;

/**
 * Returns whether a resource type is an SQS policy form owned by `INTEGRATION-003`.
 */
export function isSqsPolicyResourceType(resourceType: string): boolean {
    return sqsPolicyAdapterByResourceType[resourceType] !== undefined;
}
