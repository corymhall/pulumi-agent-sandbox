import type { ResourceValidationPolicy } from "@pulumi/policy";

/**
 * Returns whether a resource token belongs to an IAM module in either AWS provider.
 */
export function isIamResourceType(resourceType: string): boolean {
    return resourceType.startsWith("aws:iam/") || resourceType.startsWith("aws-native:iam:");
}

/**
 * `IAM-001` denies all IAM resources when the optional strict profile enables it.
 */
export const denyAllIamResources: ResourceValidationPolicy = {
    name: "iam-001-deny-all-iam-resources",
    description: "The strict profile must not manage IAM resources.",
    enforcementLevel: "disabled",
    severity: "critical",
    /**
     * Reports every IAM resource while the strict profile is active.
     */
    validateResource: (args, reportViolation) => {
        if (isIamResourceType(args.type)) {
            reportViolation(`IAM-001: IAM resource type '${args.type}' is not permitted in the strict profile.`);
        }
    },
};
