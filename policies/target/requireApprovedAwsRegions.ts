import type { PolicyProviderResource, ResourceValidationPolicy } from "@pulumi/policy";

import { getResourcePackage } from "../exec/restrictResourcePackages";
import { readOptionalProperty } from "../readProperty";

/**
 * Primary Region for sandbox resources and providers.
 */
export const primaryAwsRegion = "us-east-2";
/**
 * Region used by approved AWS global-service exceptions.
 */
export const globalAwsRegion = "us-east-1";

/**
 * AWS provider packages that expose Region configuration.
 */
const regionalProviderPackages: ReadonlySet<string> = new Set(["aws", "aws-native"]);
/**
 * ACM resource types permitted in the global-service Region.
 */
const usEast1AcmResourceTypes: ReadonlySet<string> = new Set([
    "aws:acm/certificate:Certificate",
    "aws:acm/certificateValidation:CertificateValidation",
]);
/**
 * WAF resource types permitted in the global-service Region when scoped to CloudFront.
 */
const cloudFrontScopedWafResourceTypes: ReadonlySet<string> = new Set([
    "aws:wafv2/apiKey:ApiKey",
    "aws:wafv2/ipSet:IpSet",
    "aws:wafv2/regexPatternSet:RegexPatternSet",
    "aws:wafv2/ruleGroup:RuleGroup",
    "aws:wafv2/webAcl:WebAcl",
]);

/**
 * Returns whether a resource qualifies for a narrow `us-east-1` exception.
 */
function isUsEast1Exception(resourceType: string, props: Record<string, unknown>): boolean {
    if (usEast1AcmResourceTypes.has(resourceType)) {
        return true;
    }

    if (!cloudFrontScopedWafResourceTypes.has(resourceType)) {
        return false;
    }

    return readOptionalProperty(props, "scope") === "CLOUDFRONT";
}

/**
 * Reports a violation when an associated provider does not use the primary Region.
 */
function validateProviderRegion(provider: PolicyProviderResource, reportViolation: (message: string) => void): void {
    const region = readOptionalProperty(provider.props, "region");
    if (region !== primaryAwsRegion) {
        const actualRegion = typeof region === "string" ? region : "unset";
        reportViolation(
            `TARGET-002: Provider '${provider.name}' must use Region '${primaryAwsRegion}', not '${actualRegion}'.`,
        );
    }
}

/**
 * `TARGET-002` restricts AWS provider and resource Regions.
 */
export const requireApprovedAwsRegions: ResourceValidationPolicy = {
    name: "target-002-require-approved-aws-regions",
    description: "AWS resources must use an approved provider and resource Region.",
    enforcementLevel: "mandatory",
    severity: "critical",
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
        if (resourceRegion === undefined || resourceRegion === primaryAwsRegion) {
            return;
        }
        if (resourceRegion === globalAwsRegion && isUsEast1Exception(args.type, args.props)) {
            return;
        }

        const actualRegion = typeof resourceRegion === "string" ? resourceRegion : "invalid";
        reportViolation(
            `TARGET-002: Resource type '${args.type}' cannot use Region '${actualRegion}'. ` +
                `Use '${primaryAwsRegion}' or an approved '${globalAwsRegion}' global-service exception.`,
        );
    },
};
