import type { ResourceValidationPolicy } from "@pulumi/policy";

import { getResourceTypeDecision } from "./resourceTypeDecisions";

/**
 * Returns whether a resource is a Pulumi root stack or provider resource handled by other policies.
 */
function isPolicyInfrastructureResource(resourceType: string): boolean {
    return resourceType === "pulumi:pulumi:Stack" || resourceType.startsWith("pulumi:providers:");
}

/**
 * `EXEC-003` applies the single reviewed allow or deny decision for every resource type.
 */
export const restrictResourceTypes: ResourceValidationPolicy = {
    name: "exec-003-restrict-resource-types",
    description: "Every managed resource type must have one reviewed allow decision.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Denies unreviewed resource types and reviewed types with a permanent deny decision.
     */
    validateResource: (args, reportViolation) => {
        if (isPolicyInfrastructureResource(args.type)) {
            return;
        }

        const decision = getResourceTypeDecision(args.type);
        if (!decision) {
            reportViolation(`EXEC-003: Resource type '${args.type}' has not been reviewed and is not permitted.`);
            return;
        }
        if (decision.decision === "deny") {
            reportViolation(
                `EXEC-003: Resource type '${args.type}' is not permitted (${decision.category}: ${decision.reason}).`,
            );
        }
    },
};
