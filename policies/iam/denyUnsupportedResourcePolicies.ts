import type { ResourceValidationArgs, ResourceValidationPolicy } from "@pulumi/policy";

import { isSqsPolicyResourceType } from "../integration/allowSnsSqsDelivery";
import { isLambdaPermissionResourceType } from "../integration/lambdaPermission";
import { isPropertyRecord, readOptionalProperty } from "../readProperty";
import { hasAllowPrincipal, normalizePolicyDocument, PolicyDocumentError } from "./policyDocument";
import { isIamResourceType } from "./resourceTypes";

/**
 * Property names that can hold a resource policy or a provider policy wrapper.
 */
const resourcePolicyPropertyNames: ReadonlySet<string> = new Set([
    "accessPolicies",
    "accessPolicy",
    "deliveryDestinationPolicy",
    "destinationPolicy",
    "fileSystemPolicy",
    "keyPolicy",
    "namespaceResourcePolicy",
    "policy",
    "policyDocument",
    "repositoryPolicy",
    "repositoryPolicyText",
    "resourcePolicy",
    "resourcePolicyDocument",
    "s3AccessPolicy",
]);

/**
 * Resource types whose `policy` input is a non-IAM JSON configuration (not an IAM policy document).
 */
const nonIamPolicyResourceTypes: ReadonlySet<string> = new Set(["aws:ecr/lifecyclePolicy:LifecyclePolicy"]);

/**
 * Nested property containers that can hold an optional resource policy without requiring one.
 */
const nestedPolicyContainersByResourceType: Readonly<Record<string, readonly string[]>> = {
    "aws-native:dynamodb:Table": ["streamSpecification"],
};

/**
 * Lambda service principals owned by specific integration policies.
 */
const supportedLambdaPermissionPrincipals: ReadonlySet<string> = new Set(["events.amazonaws.com", "s3.amazonaws.com"]);

/**
 * Queue resource forms that can expose a separate redrive permission policy.
 */
const sqsQueueResourceTypes: ReadonlySet<string> = new Set(["aws:sqs/queue:Queue", "aws-native:sqs:Queue"]);

/**
 * KMS key policies are outside the supported integration-grant inventory.
 */
const kmsKeyResourceTypes: ReadonlySet<string> = new Set(["aws:kms/key:Key", "aws-native:kms:Key"]);

/**
 * Returns whether an object has a case-insensitive IAM `Statement` property.
 */
function hasStatement(value: object): boolean {
    return Object.keys(value).some((key) => key.toLowerCase() === "statement");
}

/**
 * Reports principal grants in resource policies not owned by a narrow integration rule.
 */
function inspectPolicyProperties(
    args: ResourceValidationArgs,
    value: unknown,
    propertyPath: string,
    reportViolation: (message: string) => void,
    seen: WeakSet<object>,
): boolean {
    if (!isPropertyRecord(value) && !Array.isArray(value)) {
        return false;
    }
    if (seen.has(value)) {
        return false;
    }
    seen.add(value);

    let found = false;
    if (Array.isArray(value)) {
        for (let index = 0; index < value.length; index += 1) {
            const child: unknown = value[index];
            if (child === undefined) {
                continue;
            }
            const childPath = propertyPath ? `${propertyPath}.${index}` : String(index);
            if (inspectPolicyProperties(args, child, childPath, reportViolation, seen)) {
                found = true;
            }
        }
        return found;
    }

    for (const key of Object.keys(value)) {
        if (!resourcePolicyPropertyNames.has(key)) {
            continue;
        }
        // Filter by key before reading value[key] so unknown unrelated properties do not throw during preview.
        const child = value[key];
        if (child === undefined) {
            continue;
        }
        const childPath = propertyPath ? `${propertyPath}.${key}` : key;
        found = true;
        if (typeof child === "string" || (typeof child === "object" && child !== null && hasStatement(child))) {
            try {
                if (hasAllowPrincipal(normalizePolicyDocument(child))) {
                    reportViolation(
                        `IAM-017: Resource type '${args.type}' has an unsupported principal grant in property '${childPath}'.`,
                    );
                }
            } catch (error) {
                if (!(error instanceof PolicyDocumentError)) {
                    throw error;
                }
                reportViolation(
                    `IAM-017: Resource type '${args.type}' has a malformed resource policy property '${childPath}'.`,
                );
            }
            continue;
        }

        const nestedFound = inspectPolicyProperties(args, child, childPath, reportViolation, seen);
        if (!nestedFound) {
            reportViolation(
                `IAM-017: Resource type '${args.type}' has an unsupported resource policy property '${childPath}'.`,
            );
        }
    }
    return found;
}

/**
 * `IAM-017` denies resource-policy grants not owned by a narrow supported integration.
 */
export const denyUnsupportedResourcePolicies: ResourceValidationPolicy = {
    name: "iam-017-deny-unsupported-resource-policies",
    description: "Resource-policy grants must use a supported service integration.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Remove unsupported resource-policy principal grants and redrive policies, or replace them with a supported bounded integration (`INTEGRATION-001` S3-to-Lambda, `INTEGRATION-002` EventBridge-to-Lambda, or `INTEGRATION-003` SNS-to-SQS).",
    /**
     * Rejects unsupported Lambda principals and other explicit resource-policy grants.
     */
    validateResource: (args, reportViolation) => {
        if (
            isIamResourceType(args.type) ||
            kmsKeyResourceTypes.has(args.type) ||
            nonIamPolicyResourceTypes.has(args.type)
        ) {
            return;
        }
        if (sqsQueueResourceTypes.has(args.type)) {
            if (readOptionalProperty(args.props, "redriveAllowPolicy") !== undefined) {
                reportViolation(`IAM-017: Resource type '${args.type}' has an unsupported redrive permission policy.`);
            }
            if (args.type === "aws:sqs/queue:Queue") {
                return;
            }
        }
        if (isSqsPolicyResourceType(args.type)) {
            return;
        }
        if (isLambdaPermissionResourceType(args.type)) {
            const principal = readOptionalProperty(args.props, "principal");
            if (typeof principal !== "string" || !supportedLambdaPermissionPrincipals.has(principal)) {
                reportViolation(
                    `IAM-017: Resource type '${args.type}' uses an unsupported Lambda permission principal.`,
                );
            }
            return;
        }
        inspectPolicyProperties(args, args.props, "", reportViolation, new WeakSet());
        const nestedContainers = nestedPolicyContainersByResourceType[args.type] ?? [];
        const seen = new WeakSet<object>();
        for (const containerKey of nestedContainers) {
            const container = readOptionalProperty(args.props, containerKey);
            if (container !== undefined) {
                inspectPolicyProperties(args, container, containerKey, reportViolation, seen);
            }
        }
    },
};
