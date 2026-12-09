import type { ResourceValidationPolicy } from "@pulumi/policy";

/**
 * Pulumi resource packages that the sandbox can load.
 */
export const allowedResourcePackages = ["aws", "awsx", "aws-native"] as const;

/**
 * Set form of the allowed package inventory.
 */
const allowedResourcePackageSet: ReadonlySet<string> = new Set(allowedResourcePackages);
/**
 * Built-in Pulumi root stack token, which has no provider package.
 */
const rootStackResourceType = "pulumi:pulumi:Stack";

/**
 * Returns the package segment from a valid Pulumi resource or provider token.
 */
export function getResourcePackage(resourceType: string): string | undefined {
    const [packageName, moduleName, typeName, ...extraSegments] = resourceType.split(":");
    if (!packageName || !moduleName || !typeName || extraSegments.length > 0) {
        return undefined;
    }

    if (packageName === "pulumi" && moduleName === "providers") {
        return typeName;
    }

    return packageName;
}

/**
 * Returns whether a resource belongs to an allowed package or is the root stack.
 */
export function isAllowedResourcePackage(resourceType: string): boolean {
    if (resourceType === rootStackResourceType) {
        return true;
    }

    const packageName = getResourcePackage(resourceType);
    return packageName !== undefined && allowedResourcePackageSet.has(packageName);
}

/**
 * `EXEC-002` denies malformed tokens and resources from unapproved packages.
 */
export const restrictResourcePackages: ResourceValidationPolicy = {
    name: "exec-002-restrict-resource-packages",
    description: "Resources must use an approved Pulumi package.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Use only approved Pulumi AWS packages (`aws`, `awsx`, or `aws-native`). Remove resources from unapproved or dynamic provider packages.",
    /**
     * Reports malformed tokens and resources outside the package allowlist.
     */
    validateResource: (args, reportViolation) => {
        if (!isAllowedResourcePackage(args.type)) {
            const packageName = getResourcePackage(args.type) ?? "unknown";
            reportViolation(`EXEC-002: Resource package '${packageName}' for type '${args.type}' is not permitted.`);
        }
    },
};
