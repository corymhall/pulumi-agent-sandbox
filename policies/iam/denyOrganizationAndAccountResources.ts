import type { ResourceValidationPolicy } from "@pulumi/policy";

/**
 * Returns whether a token manages AWS Organizations or account-level configuration.
 */
export function isOrganizationOrAccountResourceType(resourceType: string): boolean {
    return (
        resourceType.startsWith("aws:organizations/") ||
        resourceType.startsWith("aws-native:organizations:") ||
        resourceType.startsWith("aws:account/") ||
        resourceType.startsWith("aws-native:account:") ||
        resourceType === "aws:iam/organizationsFeatures:OrganizationsFeatures"
    );
}

/**
 * `IAM-019` denies Organizations and account-management resources.
 */
export const denyOrganizationAndAccountResources: ResourceValidationPolicy = {
    name: "iam-019-deny-organization-and-account-resources",
    description: "The sandbox must not manage AWS Organizations or account resources.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Reports resource types that can change an AWS organization or account.
     */
    validateResource: (args, reportViolation) => {
        if (isOrganizationOrAccountResourceType(args.type)) {
            reportViolation(
                `IAM-019: Organization or account resource type '${args.type}' is not permitted in the sandbox.`,
            );
        }
    },
};
