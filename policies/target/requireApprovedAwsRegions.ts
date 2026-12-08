import type { PolicyProviderResource, ResourceValidationPolicy } from "@pulumi/policy";

import { getResourcePackage } from "../exec/restrictResourcePackages";
import { isPropertyRecord, readOptionalProperty } from "../readProperty";

/**
 * Approved AWS Regions for sandbox providers and resources.
 */
export const approvedAwsRegions = ["us-east-2", "us-west-2", "us-east-1"] as const;

/**
 * Set form of the approved AWS Region allowlist.
 */
export const approvedAwsRegionSet: ReadonlySet<string> = new Set(approvedAwsRegions);

/**
 * Formatted Region allowlist used in violation diagnostics.
 */
const approvedAwsRegionList = approvedAwsRegions.join(", ");

/**
 * AWS provider packages that expose Region configuration.
 */
const regionalProviderPackages: ReadonlySet<string> = new Set(["aws", "aws-native"]);

/**
 * Returns whether a raw property value is one of the approved AWS Regions.
 */
function isApprovedRegion(value: unknown): boolean {
    return typeof value === "string" && approvedAwsRegionSet.has(value);
}

/**
 * Reports a violation when an associated provider does not use an approved Region.
 */
function validateProviderRegion(provider: PolicyProviderResource, reportViolation: (message: string) => void): void {
    const region = readOptionalProperty(provider.props, "region");
    if (!isApprovedRegion(region)) {
        const actualRegion = typeof region === "string" ? region : "unset";
        reportViolation(
            `TARGET-002: Provider '${provider.name}' must use an approved Region (${approvedAwsRegionList}), not '${actualRegion}'.`,
        );
    }
}

/**
 * `TARGET-002` restricts AWS provider and resource Regions to the approved allowlist.
 */
export const requireApprovedAwsRegions: ResourceValidationPolicy = {
    name: "target-002-require-approved-aws-regions",
    description: "AWS resources must use an approved provider and resource Region.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps: `Configure AWS providers, resource \`region\` overrides, and DynamoDB replica/witness Regions to use an approved Region (${approvedAwsRegionList}).`,
    /**
     * Validates provider association, provider Region, and resource-level Region overrides.
     */
    validateResource: (args, reportViolation) => {
        const packageName = getResourcePackage(args.type);
        if (!packageName || !regionalProviderPackages.has(packageName)) {
            return;
        }

        if (args.type === `pulumi:providers:${packageName}`) {
            validateProviderRegion(
                { type: args.type, props: args.props, urn: args.urn, name: args.name },
                reportViolation,
            );
            return;
        }

        const expectedProviderType = `pulumi:providers:${packageName}`;
        if (!args.provider) {
            reportViolation(
                `TARGET-002: Resource type '${args.type}' must have an associated ${packageName} provider.`,
            );
            return;
        }
        if (args.provider.type !== expectedProviderType) {
            reportViolation(
                `TARGET-002: Resource type '${args.type}' must use provider type '${expectedProviderType}', not '${args.provider.type}'.`,
            );
            return;
        }

        validateProviderRegion(args.provider, reportViolation);

        const resourceRegion = readOptionalProperty(args.props, "region");
        if (resourceRegion !== undefined && !isApprovedRegion(resourceRegion)) {
            const actualRegion = typeof resourceRegion === "string" ? resourceRegion : "invalid";
            reportViolation(
                `TARGET-002: Resource type '${args.type}' cannot use Region '${actualRegion}'. ` +
                    `Use an approved Region (${approvedAwsRegionList}).`,
            );
        }

        if (args.type === "aws:dynamodb/table:Table") {
            validateDynamoDbMultiRegionTargets(args.props, reportViolation);
        }
    },
};

/**
 * Validates DynamoDB Global Table `replicas` and `globalTableWitness` Region overrides.
 */
function validateDynamoDbMultiRegionTargets(
    props: Record<string, unknown>,
    reportViolation: (message: string) => void,
): void {
    const replicas = readOptionalProperty(props, "replicas");
    if (replicas !== undefined) {
        if (!Array.isArray(replicas)) {
            reportViolation(
                "TARGET-002: Resource type 'aws:dynamodb/table:Table' property 'replicas' must be a list of replica configurations.",
            );
        } else {
            for (const replica of replicas) {
                if (!isPropertyRecord(replica)) {
                    reportViolation(
                        "TARGET-002: Resource type 'aws:dynamodb/table:Table' replica entry must be an object.",
                    );
                    continue;
                }
                const regionName = readOptionalProperty(replica, "regionName");
                if (regionName !== undefined && !isApprovedRegion(regionName)) {
                    const actualRegion = typeof regionName === "string" ? regionName : "invalid";
                    reportViolation(
                        `TARGET-002: Resource type 'aws:dynamodb/table:Table' replica cannot use Region '${actualRegion}'. ` +
                            `Use an approved Region (${approvedAwsRegionList}).`,
                    );
                }
            }
        }
    }

    const witness = readOptionalProperty(props, "globalTableWitness");
    if (witness !== undefined) {
        if (!isPropertyRecord(witness)) {
            reportViolation(
                "TARGET-002: Resource type 'aws:dynamodb/table:Table' property 'globalTableWitness' must be an object.",
            );
        } else {
            const regionName = readOptionalProperty(witness, "regionName");
            if (regionName !== undefined && !isApprovedRegion(regionName)) {
                const actualRegion = typeof regionName === "string" ? regionName : "invalid";
                reportViolation(
                    `TARGET-002: Resource type 'aws:dynamodb/table:Table' witness cannot use Region '${actualRegion}'. ` +
                        `Use an approved Region (${approvedAwsRegionList}).`,
                );
            }
        }
    }
}
