import type { ResourceValidationArgs, ResourceValidationPolicy } from "@pulumi/policy";

import type { ConfiguredRemediationPolicy, ConfiguredValidationArgs } from "../configuredValidation";
import { readOptionalProperty } from "../readProperty";
import { boundedIamResourceTypes, isIamResourceType } from "./resourceTypes";

/**
 * Trusted naming scope and permissions boundary for agent-managed IAM resources.
 */
interface BoundedIamConfig {
    /**
     * Required prefix for IAM identity names and attachment targets.
     */
    readonly iamNamePrefix: string;
    /**
     * Required IAM path prefix for roles, policies, and Batch instance profiles.
     */
    readonly iamPathPrefix: string;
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
 * IAM identity types that support a permissions-boundary input.
 */
const boundaryResourceTypes: ReadonlySet<string> = new Set([
    "aws:iam/role:Role",
    "aws:iam/user:User",
    "aws-native:iam:Role",
    "aws-native:iam:User",
]);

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
 * Requires at least one configured property and validates each value against a trusted prefix.
 */
function validateOneConfiguredPrefix(
    args: Pick<ResourceValidationArgs, "type" | "props">,
    propertyNames: readonly string[],
    expectedPrefix: string,
    description: string,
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
                `IAM-002: Resource type '${args.type}' property '${propertyName}' must use the configured ${description} prefix.`,
            );
        }
    }
    if (!configured) {
        reportViolation(`IAM-002: Resource type '${args.type}' must configure a known ${description}.`);
    }
}

/**
 * Prevents policies and Batch instance profiles from targeting roles outside the sandbox naming scope.
 */
function validateRoleTargets(
    args: Pick<ResourceValidationArgs, "type" | "props">,
    fields: IdentityFields,
    namePrefix: string,
    reportViolation: (message: string) => void,
): void {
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
        if (!Array.isArray(value) || !value.every((role) => typeof role === "string" && role.startsWith(namePrefix))) {
            reportViolation(
                `IAM-002: Resource type '${args.type}' must target only known sandbox roles in property '${propertyName}'.`,
            );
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
 * `IAM-002` remediates role boundaries and validates bounded IAM identities and targets.
 */
export const requireBoundedIamResources: ConfiguredRemediationPolicy<BoundedIamConfig> = {
    name: "iam-002-require-bounded-iam-resources",
    description: "IAM resources must use sandbox identities and the trusted permissions boundary.",
    enforcementLevel: "remediate",
    severity: "critical",
    configSchema: {
        properties: {
            iamNamePrefix: { type: "string", minLength: 1 },
            iamPathPrefix: { type: "string", pattern: "^/.+/$" },
            permissionsBoundaryArn: { type: "string", pattern: "^arn:aws:iam::[0-9]{12}:policy/.+" },
        },
        required: ["iamNamePrefix", "iamPathPrefix", "permissionsBoundaryArn"],
    },
    /**
     * Attaches the configured boundary to each identity type that supports one.
     */
    remediateResource: (args: ConfiguredValidationArgs<BoundedIamConfig>) => {
        if (!boundaryResourceTypes.has(args.type)) {
            return;
        }
        const { permissionsBoundaryArn } = getConfig(args);
        const boundary = readOptionalProperty(args.props, "permissionsBoundary");
        if (boundary === permissionsBoundaryArn) {
            return;
        }
        return { ...args.props, permissionsBoundary: permissionsBoundaryArn };
    },
    /**
     * Validates naming scope, boundary, and attachment targets for gate-approved IAM types.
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

        const fields = identityFieldsByResourceType[args.type];
        if (!fields) {
            reportViolation(`IAM-002: IAM resource type '${args.type}' has no identity validation adapter.`);
            return;
        }
        if (fields.names) {
            validateOneConfiguredPrefix(args, fields.names, config.iamNamePrefix, "name", reportViolation);
        }
        if (fields.paths) {
            validateOneConfiguredPrefix(args, fields.paths, config.iamPathPrefix, "path", reportViolation);
        }
        validateRoleTargets(args, fields, config.iamNamePrefix, reportViolation);
    },
} satisfies ResourceValidationPolicy;
