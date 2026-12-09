import type { ResourceValidationArgs, ResourceValidationPolicy } from "@pulumi/policy";

import type { ConfiguredRemediationPolicy, ConfiguredValidationArgs } from "../configuredValidation";
import { readOptionalProperty } from "../readProperty";
import { boundedIamResourceTypes, isIamResourceType } from "./resourceTypes";

/**
 * Trusted permissions boundary and optional naming/path controls for agent-managed IAM resources.
 */
interface BoundedIamConfig {
    /**
     * Optional required prefix for IAM identity names and attachment targets.
     */
    readonly iamNamePrefix?: string;
    /**
     * Optional required IAM path prefix for roles, policies, and instance profiles.
     */
    readonly iamPathPrefix?: string;
    /**
     * Exact trusted permissions-boundary policy ARN.
     */
    readonly permissionsBoundaryArn: string;
}

/**
 * Set form of the gate-approved bounded IAM resource inventory.
 */
const boundedIamResourceTypeSet: ReadonlySet<string> = new Set(boundedIamResourceTypes);
/**
 * IAM role types that support a permissions-boundary input.
 */
const boundaryResourceTypes: ReadonlySet<string> = new Set(["aws:iam/role:Role", "aws-native:iam:Role"]);
/**
 * Managed IAM policy types checked against `permissionsBoundaryArn` name/path collisions.
 */
const policyResourceTypes: ReadonlySet<string> = new Set(["aws:iam/policy:Policy", "aws-native:iam:ManagedPolicy"]);

/**
 * Provider-specific properties that identify created identities and attachment targets.
 */
interface IdentityFields {
    /**
     * Identity-list properties that must remain absent or empty.
     */
    readonly forbiddenTargetLists?: readonly string[];
    /**
     * Properties that hold a created IAM identity name or name prefix.
     */
    readonly names?: readonly string[];
    /**
     * Properties that hold a created IAM identity path.
     */
    readonly paths?: readonly string[];
    /**
     * Properties that hold one target role name.
     */
    readonly roleTargets?: readonly string[];
    /**
     * Properties that hold a list of target role names.
     */
    readonly roleTargetLists?: readonly string[];
}

/**
 * Property adapters for every IAM resource type allowed by the resource-type gate.
 */
const identityFieldsByResourceType: Readonly<Record<string, IdentityFields>> = {
    "aws:iam/instanceProfile:InstanceProfile": {
        names: ["name", "namePrefix"],
        paths: ["path"],
        roleTargets: ["role"],
    },
    "aws:iam/policy:Policy": { names: ["name", "namePrefix"], paths: ["path"] },
    "aws:iam/role:Role": { names: ["name", "namePrefix"], paths: ["path"] },
    "aws:iam/rolePoliciesExclusive:RolePoliciesExclusive": { roleTargets: ["roleName"] },
    "aws:iam/rolePolicy:RolePolicy": { roleTargets: ["role"] },
    "aws:iam/rolePolicyAttachment:RolePolicyAttachment": { roleTargets: ["role"] },
    "aws:iam/rolePolicyAttachmentsExclusive:RolePolicyAttachmentsExclusive": { roleTargets: ["roleName"] },
    "aws-native:iam:InstanceProfile": { names: ["instanceProfileName"], paths: ["path"], roleTargetLists: ["roles"] },
    "aws-native:iam:ManagedPolicy": {
        forbiddenTargetLists: ["groups", "users"],
        names: ["managedPolicyName"],
        paths: ["path"],
        roleTargetLists: ["roles"],
    },
    "aws-native:iam:Role": { names: ["roleName"], paths: ["path"] },
    "aws-native:iam:RolePolicy": { roleTargets: ["roleName"] },
};

/**
 * Reads trusted bounded-IAM configuration for the current policy evaluation.
 */
function getConfig(args: ConfiguredValidationArgs<BoundedIamConfig>): BoundedIamConfig {
    return args.getConfig();
}

/**
 * Extracts the IAM path and name from a managed policy ARN.
 */
function parsePolicyPathAndName(arn: string): { readonly path: string; readonly name: string } | undefined {
    const match = /^arn:aws:iam::[0-9]{12}:policy(\/(?:[^/]+\/)*)([^/]+)$/u.exec(arn);
    if (!match || !match[1] || !match[2]) {
        return undefined;
    }
    return { path: match[1], name: match[2] };
}

/**
 * Prevents declared managed policies from colliding with the trusted permissions-boundary policy.
 */
function validateBoundaryPolicyCollision(
    args: Pick<ResourceValidationArgs, "type" | "props">,
    permissionsBoundaryArn: string,
    reportViolation: (message: string) => void,
): void {
    const boundary = parsePolicyPathAndName(permissionsBoundaryArn);
    if (!boundary) {
        reportViolation(
            "IAM-002: Configured 'permissionsBoundaryArn' must be a valid customer-managed IAM policy ARN.",
        );
        return;
    }
    const rawPath = readOptionalProperty(args.props, "path");
    if (rawPath !== undefined && typeof rawPath !== "string") {
        reportViolation(`IAM-002: Resource type '${args.type}' property 'path' must be a string when configured.`);
        return;
    }
    const effectivePath = rawPath === undefined || rawPath === "" ? "/" : rawPath;
    if (effectivePath.toLowerCase() !== boundary.path.toLowerCase()) {
        return;
    }
    const nameProperty = args.type === "aws:iam/policy:Policy" ? "name" : "managedPolicyName";
    const name = readOptionalProperty(args.props, nameProperty);
    const namePrefix =
        args.type === "aws:iam/policy:Policy" ? readOptionalProperty(args.props, "namePrefix") : undefined;
    const normalizedBoundaryName = boundary.name.toLowerCase();
    const matchesExactName = typeof name === "string" && name.toLowerCase() === normalizedBoundaryName;
    const matchesGeneratedPrefix =
        typeof namePrefix === "string" &&
        namePrefix.length > 0 &&
        normalizedBoundaryName.startsWith(namePrefix.toLowerCase()) &&
        /^[0-9a-f]{26}$/iu.test(boundary.name.slice(namePrefix.length));
    if (matchesExactName || matchesGeneratedPrefix) {
        reportViolation(
            `IAM-002: Resource type '${args.type}' must not declare a policy matching the trusted permissions boundary.`,
        );
    }
}

/**
 * Requires at least one configured name property and validates each value against `expectedPrefix`.
 */
function validateOneConfiguredPrefix(
    args: Pick<ResourceValidationArgs, "type" | "props">,
    propertyNames: readonly string[],
    expectedPrefix: string,
    reportViolation: (message: string) => void,
): void {
    let configured = false;
    for (const propertyName of propertyNames) {
        const value = readOptionalProperty(args.props, propertyName);
        if (value === undefined) {
            continue;
        }
        configured = true;
        if (typeof value !== "string" || !value.startsWith(expectedPrefix)) {
            reportViolation(
                `IAM-002: Resource type '${args.type}' property '${propertyName}' must use the configured name prefix.`,
            );
        }
    }
    if (!configured) {
        reportViolation(`IAM-002: Resource type '${args.type}' must configure a known name.`);
    }
}

/**
 * Validates that every IAM path property on a resource stays within `expectedPathPrefix`.
 */
function validatePathPrefix(
    args: Pick<ResourceValidationArgs, "type" | "props">,
    propertyNames: readonly string[],
    expectedPathPrefix: string,
    reportViolation: (message: string) => void,
): void {
    let configured = false;
    for (const propertyName of propertyNames) {
        const value = readOptionalProperty(args.props, propertyName);
        if (value === undefined) {
            continue;
        }
        configured = true;
        if (
            typeof value !== "string" ||
            !value.startsWith(expectedPathPrefix) ||
            !value.endsWith("/") ||
            value.includes("..") ||
            value.includes("//")
        ) {
            reportViolation(
                `IAM-002: Resource type '${args.type}' property '${propertyName}' must use the configured path prefix.`,
            );
        }
    }
    if (!configured) {
        reportViolation(`IAM-002: Resource type '${args.type}' must configure a known path.`);
    }
}

/**
 * Prevents policies and instance profiles from targeting non-sandbox identities or optional prefix violations.
 */
function validateRoleTargets(
    args: Pick<ResourceValidationArgs, "type" | "props">,
    fields: IdentityFields,
    namePrefix: string | undefined,
    reportViolation: (message: string) => void,
): void {
    if (namePrefix !== undefined) {
        for (const propertyName of fields.roleTargets ?? []) {
            const value = readOptionalProperty(args.props, propertyName);
            if (typeof value !== "string" || !value.startsWith(namePrefix)) {
                reportViolation(
                    `IAM-002: Resource type '${args.type}' must target a known sandbox role in property '${propertyName}'.`,
                );
            }
        }
        for (const propertyName of fields.roleTargetLists ?? []) {
            const value = readOptionalProperty(args.props, propertyName);
            if (value === undefined) {
                continue;
            }
            if (
                !Array.isArray(value) ||
                !value.every((role) => typeof role === "string" && role.startsWith(namePrefix))
            ) {
                reportViolation(
                    `IAM-002: Resource type '${args.type}' must target only known sandbox roles in property '${propertyName}'.`,
                );
            }
        }
    }
    for (const propertyName of fields.forbiddenTargetLists ?? []) {
        const value = readOptionalProperty(args.props, propertyName);
        if (value !== undefined && (!Array.isArray(value) || value.length > 0)) {
            reportViolation(
                `IAM-002: Resource type '${args.type}' must not target identities in property '${propertyName}'.`,
            );
        }
    }
}

/**
 * `IAM-002` remediates role boundaries and optional IAM path prefixes and validates bounded IAM resources.
 */
export const requireBoundedIamResources: ConfiguredRemediationPolicy<BoundedIamConfig> = {
    name: "iam-002-require-bounded-iam-resources",
    description: "IAM resources must use the trusted permissions boundary and allowed identity targets.",
    enforcementLevel: "remediate",
    severity: "critical",
    remediationSteps:
        "Attach the configured `permissionsBoundaryArn`, keep IAM names and paths within any configured `iamNamePrefix`/`iamPathPrefix`, avoid colliding with the boundary policy name, and target only allowed same-stack sandbox roles.",
    configSchema: {
        properties: {
            iamNamePrefix: { type: "string", minLength: 1 },
            iamPathPrefix: { type: "string", pattern: "^/.+/$" },
            permissionsBoundaryArn: {
                type: "string",
                pattern: "^arn:aws:iam::[0-9]{12}:policy/(?:[^/]+/)*[^/]+$",
            },
        },
        required: ["permissionsBoundaryArn"],
    },
    /**
     * Attaches the configured boundary and default IAM path prefix without reading unrelated properties.
     */
    remediateResource: (args: ConfiguredValidationArgs<BoundedIamConfig>) => {
        if (!boundedIamResourceTypeSet.has(args.type)) {
            return;
        }
        const config = getConfig(args);
        const fields = identityFieldsByResourceType[args.type];

        // Read every inspected property before mutating args.props so a preview
        // UnknownValueError never leaves props partially modified.
        let updateBoundary = false;
        if (boundaryResourceTypes.has(args.type)) {
            const boundary = readOptionalProperty(args.props, "permissionsBoundary");
            updateBoundary = boundary !== config.permissionsBoundaryArn;
        }

        const pathsToRemediate: string[] = [];
        if (fields?.paths && config.iamPathPrefix !== undefined) {
            for (const pathProperty of fields.paths) {
                const currentPath = readOptionalProperty(args.props, pathProperty);
                if (currentPath === undefined || currentPath === "" || currentPath === "/") {
                    pathsToRemediate.push(pathProperty);
                }
            }
        }

        let changed = false;
        if (updateBoundary) {
            // Mutate in place instead of spreading args.props because spreading @pulumi/policy's
            // unknownCheckingProxy reads every sibling property and throws UnknownValueError during preview.
            args.props.permissionsBoundary = config.permissionsBoundaryArn;
            changed = true;
        }
        if (config.iamPathPrefix !== undefined) {
            for (const pathProperty of pathsToRemediate) {
                args.props[pathProperty] = config.iamPathPrefix;
                changed = true;
            }
        }
        return changed ? args.props : undefined;
    },
    /**
     * Validates boundary attachment, collision protection, prefixes, and targets.
     */
    validateResource: (args: ConfiguredValidationArgs<BoundedIamConfig>, reportViolation) => {
        if (!isIamResourceType(args.type)) {
            return;
        }
        if (!boundedIamResourceTypeSet.has(args.type)) {
            return;
        }

        const config = getConfig(args);
        if (boundaryResourceTypes.has(args.type)) {
            const boundary = readOptionalProperty(args.props, "permissionsBoundary");
            if (boundary !== config.permissionsBoundaryArn) {
                reportViolation(`IAM-002: Resource type '${args.type}' must use the trusted permissions boundary.`);
            }
        }

        if (policyResourceTypes.has(args.type)) {
            validateBoundaryPolicyCollision(args, config.permissionsBoundaryArn, reportViolation);
        }

        const fields = identityFieldsByResourceType[args.type];
        if (!fields) {
            reportViolation(`IAM-002: IAM resource type '${args.type}' has no identity validation adapter.`);
            return;
        }
        if (fields.names && config.iamNamePrefix !== undefined) {
            validateOneConfiguredPrefix(args, fields.names, config.iamNamePrefix, reportViolation);
        }
        if (fields.paths && config.iamPathPrefix !== undefined) {
            validatePathPrefix(args, fields.paths, config.iamPathPrefix, reportViolation);
        }
        validateRoleTargets(args, fields, config.iamNamePrefix, reportViolation);
    },
} satisfies ResourceValidationPolicy;
