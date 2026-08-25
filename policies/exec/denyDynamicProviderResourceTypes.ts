import type { ResourceValidationPolicy } from "@pulumi/policy";

/**
 * Dynamic-provider resource tokens that can execute unreviewed provider code.
 */
export const dynamicProviderResourceTypes = [
    "pulumi-nodejs:dynamic:Resource",
    "pulumi-python:dynamic:Resource",
] as const;

/**
 * Set form of the denied dynamic-provider resource inventory.
 */
const dynamicProviderResourceTypeSet: ReadonlySet<string> = new Set(dynamicProviderResourceTypes);

/**
 * Returns whether a Pulumi resource token identifies a denied dynamic provider.
 */
export function isDynamicProviderResourceType(resourceType: string): boolean {
    return dynamicProviderResourceTypeSet.has(resourceType);
}

/**
 * `EXEC-001` denies resource types implemented by dynamic providers.
 */
export const denyDynamicProviderResourceTypes: ResourceValidationPolicy = {
    name: "exec-001-deny-dynamic-provider-resource-types",
    description: "Dynamic-provider resources must not be used in the agent sandbox.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Reports each resource implemented by a denied dynamic-provider token.
     */
    validateResource: (args, reportViolation) => {
        if (isDynamicProviderResourceType(args.type)) {
            reportViolation(`EXEC-001: Dynamic-provider resource type '${args.type}' is not permitted.`);
        }
    },
};
