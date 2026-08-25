import type { ResourceValidationPolicy } from "@pulumi/policy";

import { readOptionalProperty } from "../readProperty";

/**
 * Explicit key-policy property for each supported KMS key resource.
 */
const keyPolicyPropertyByResourceType: Readonly<Record<string, string>> = {
    "aws:kms/key:Key": "policy",
    "aws-native:kms:Key": "keyPolicy",
};

/**
 * `DATA-007` requires KMS keys to use AWS default IAM delegation.
 */
export const denyExplicitKmsKeyPolicies: ResourceValidationPolicy = {
    name: "data-007-deny-explicit-kms-key-policies",
    description: "KMS keys must use the default account IAM delegation policy.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Reports each explicitly configured KMS key policy.
     */
    validateResource: (args, reportViolation) => {
        const propertyName = keyPolicyPropertyByResourceType[args.type];
        if (propertyName && readOptionalProperty(args.props, propertyName) !== undefined) {
            reportViolation(
                `DATA-007: Resource type '${args.type}' must not configure an explicit KMS key policy; use default IAM delegation.`,
            );
        }
    },
};

/**
 * Returns whether a resource type is a supported KMS key.
 */
export function isKmsKeyResourceType(resourceType: string): boolean {
    return keyPolicyPropertyByResourceType[resourceType] !== undefined;
}
