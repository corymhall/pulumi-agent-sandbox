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
    description: "Every managed resource type must be explicitly reviewed and allowlisted.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Use a resource type from `policies/resource/approvedResourceTypes.ts`. If an unreviewed type is needed, stop and ask a human reviewer to review and allowlist it; do not request allowlisting for permanently denied resource types.",
    /**
     * Denies unreviewed resource types and permanently denied resource types.
     */
    validateResource: (args, reportViolation) => {
        if (isPolicyInfrastructureResource(args.type)) {
            return;
        }

        const decision = getResourceTypeDecision(args.type);
        if (!decision) {
            reportViolation(
                `EXEC-003: Resource type '${args.type}' has not been reviewed yet. Stop and ask the user to review and allowlist this resource type before deploying.`,
            );
            return;
        }
        if (decision.decision === "deny") {
            reportViolation(
                `EXEC-003: Resource type '${args.type}' is permanently denied (${decision.category}: ${decision.reason}). Do not request allowlisting.`,
            );
        }
    },
};
