import type { PolicyResource, StackValidationPolicy } from "@pulumi/policy";

import { isPropertyRecord } from "../readProperty";

/**
 * One role-bearing property and the same-stack resource type that it must reference.
 */
interface RoleReference {
    /**
     * Top-level property that owns the Pulumi dependency information.
     */
    readonly dependencyProperty: string;
    /**
     * Path from the top-level property to each role value; `*` traverses an array.
     */
    readonly path: readonly string[];
    /**
     * Same-stack resource types permitted as the reference target.
     */
    readonly targetTypes: readonly string[];
    /**
     * Output properties that identify the reference target.
     */
    readonly targetValueProperties: readonly string[];
}

/**
 * IAM role resource types supported by the bounded IAM policies.
 */
const roleTypes = ["aws:iam/role:Role", "aws-native:iam:Role"] as const;

/**
 * IAM instance-profile resource types supported only for Batch compute.
 */
const instanceProfileTypes = ["aws:iam/instanceProfile:InstanceProfile", "aws-native:iam:InstanceProfile"] as const;

/**
 * Provider adapters for direct and nested workload role properties.
 */
const roleReferencesByResourceType: Readonly<Record<string, readonly RoleReference[]>> = {
    "aws:lambda/function:Function": [role("role")],
    "aws-native:lambda:Function": [role("role")],
    "aws:ecs/taskDefinition:TaskDefinition": [role("executionRoleArn"), role("taskRoleArn")],
    "aws:ecs/daemonTaskDefinition:DaemonTaskDefinition": [role("executionRoleArn"), role("taskRoleArn")],
    "aws:ecs/expressGatewayService:ExpressGatewayService": [
        role("executionRoleArn"),
        role("infrastructureRoleArn"),
        role("taskRoleArn"),
    ],
    "aws-native:ecs:TaskDefinition": [role("executionRoleArn"), role("taskRoleArn")],
    "aws:eks/addon:Addon": [role("serviceAccountRoleArn"), nestedRole("podIdentityAssociations", ["*", "roleArn"])],
    "aws:eks/cluster:Cluster": [role("roleArn")],
    "aws:eks/fargateProfile:FargateProfile": [role("podExecutionRoleArn")],
    "aws:eks/nodeGroup:NodeGroup": [role("nodeRoleArn")],
    "aws:eks/podIdentityAssociation:PodIdentityAssociation": [role("roleArn"), role("targetRoleArn")],
    "aws-native:eks:Addon": [role("serviceAccountRoleArn"), nestedRole("podIdentityAssociations", ["*", "roleArn"])],
    "aws-native:eks:Cluster": [role("roleArn")],
    "aws-native:eks:FargateProfile": [role("podExecutionRoleArn")],
    "aws-native:eks:Nodegroup": [role("nodeRole")],
    "aws-native:eks:PodIdentityAssociation": [role("roleArn"), role("targetRoleArn")],
    "aws:batch/computeEnvironment:ComputeEnvironment": [
        role("serviceRole"),
        nestedProfile("computeResources", ["instanceRole"]),
    ],
    "aws-native:batch:ComputeEnvironment": [role("serviceRole"), nestedProfile("computeResources", ["instanceRole"])],
    "aws:batch/jobDefinition:JobDefinition": batchJobRoleReferences(),
    "aws-native:batch:JobDefinition": batchJobRoleReferences(),
    "aws:apprunner/service:Service": appRunnerRoleReferences(),
    "aws-native:apprunner:Service": appRunnerRoleReferences(),
    "aws:ec2/instance:Instance": [profile("iamInstanceProfile")],
    "aws:ec2/launchConfiguration:LaunchConfiguration": [profile("iamInstanceProfile")],
    "aws:ec2/launchTemplate:LaunchTemplate": nestedProfileValues("iamInstanceProfile", []),
    "aws:ec2/spotInstanceRequest:SpotInstanceRequest": [profile("iamInstanceProfile")],
    "aws:ec2/spotFleetRequest:SpotFleetRequest": [
        nestedProfile("launchSpecifications", ["*", "iamInstanceProfileArn"]),
    ],
    "aws-native:autoscaling:LaunchConfiguration": [profile("iamInstanceProfile")],
    "aws-native:ec2:Instance": [profile("iamInstanceProfile")],
    "aws-native:ec2:LaunchTemplate": nestedProfileValues("launchTemplateData", ["iamInstanceProfile"]),
    "aws-native:ec2:SpotFleet": [
        nestedProfile("spotFleetRequestConfigData", ["launchSpecifications", "*", "iamInstanceProfile", "arn"]),
        nestedNamedProfile("spotFleetRequestConfigData", ["launchSpecifications", "*", "iamInstanceProfile", "name"]),
    ],
    "aws:iam/instanceProfile:InstanceProfile": [namedRole("role")],
    "aws-native:iam:InstanceProfile": [namedRoles("roles")],
};

/**
 * Creates an adapter for a direct role ARN property.
 */
function role(propertyName: string): RoleReference {
    return {
        dependencyProperty: propertyName,
        path: [],
        targetTypes: roleTypes,
        targetValueProperties: ["arn"],
    };
}

/**
 * Creates an adapter for one role name on an instance profile.
 */
function namedRole(propertyName: string): RoleReference {
    return {
        dependencyProperty: propertyName,
        path: [],
        targetTypes: roleTypes,
        targetValueProperties: ["name", "roleName"],
    };
}

/**
 * Creates an adapter for a list of role names on an AWS Native instance profile.
 */
function namedRoles(propertyName: string): RoleReference {
    return {
        dependencyProperty: propertyName,
        path: ["*"],
        targetTypes: roleTypes,
        targetValueProperties: ["name", "roleName"],
    };
}

/**
 * Creates an adapter for a direct instance-profile name or ARN.
 */
function profile(propertyName: string): RoleReference {
    return {
        dependencyProperty: propertyName,
        path: [],
        targetTypes: instanceProfileTypes,
        targetValueProperties: ["arn", "instanceProfileName", "name"],
    };
}

/**
 * Creates adapters for provider objects that select an instance profile by ARN or name.
 */
function nestedProfileValues(propertyName: string, path: readonly string[]): readonly RoleReference[] {
    return [nestedProfile(propertyName, [...path, "arn"]), nestedNamedProfile(propertyName, [...path, "name"])];
}

/**
 * Creates an adapter for a nested instance-profile ARN.
 */
function nestedProfile(propertyName: string, path: readonly string[]): RoleReference {
    return {
        dependencyProperty: propertyName,
        path,
        targetTypes: instanceProfileTypes,
        targetValueProperties: ["arn"],
    };
}

/**
 * Creates an adapter for a nested instance-profile name.
 */
function nestedNamedProfile(propertyName: string, path: readonly string[]): RoleReference {
    return {
        dependencyProperty: propertyName,
        path,
        targetTypes: instanceProfileTypes,
        targetValueProperties: ["instanceProfileName", "name"],
    };
}

/**
 * Returns role adapters for Batch job-definition container forms.
 */
function batchJobRoleReferences(): readonly RoleReference[] {
    return [
        nestedRole("containerProperties", ["executionRoleArn"]),
        nestedRole("containerProperties", ["jobRoleArn"]),
        nestedRole("ecsProperties", ["taskProperties", "*", "executionRoleArn"]),
        nestedRole("ecsProperties", ["taskProperties", "*", "taskRoleArn"]),
        nestedRole("nodeProperties", ["nodeRangeProperties", "*", "container", "executionRoleArn"]),
        nestedRole("nodeProperties", ["nodeRangeProperties", "*", "container", "jobRoleArn"]),
        nestedRole("nodeProperties", [
            "nodeRangeProperties",
            "*",
            "ecsProperties",
            "taskProperties",
            "*",
            "executionRoleArn",
        ]),
        nestedRole("nodeProperties", [
            "nodeRangeProperties",
            "*",
            "ecsProperties",
            "taskProperties",
            "*",
            "taskRoleArn",
        ]),
    ];
}

/**
 * Returns role adapters for App Runner service configuration.
 */
function appRunnerRoleReferences(): readonly RoleReference[] {
    return [
        nestedRole("instanceConfiguration", ["instanceRoleArn"]),
        nestedRole("sourceConfiguration", ["authenticationConfiguration", "accessRoleArn"]),
    ];
}

/**
 * Creates an adapter for a nested role ARN.
 */
function nestedRole(propertyName: string, path: readonly string[]): RoleReference {
    return {
        dependencyProperty: propertyName,
        path,
        targetTypes: roleTypes,
        targetValueProperties: ["arn"],
    };
}

/**
 * Parses provider properties that encode a nested object as JSON.
 */
function parseJsonObject(value: unknown): unknown {
    if (typeof value !== "string") {
        return value;
    }
    const trimmed = value.trimStart();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
        return value;
    }
    const parsed: unknown = JSON.parse(value);
    return parsed;
}

/**
 * A reached property value or an invalid intermediate structure. Invalid traversal
 * must not be compared with dependency outputs as if it were a completed path.
 */
type PathResult =
    | {
          /**
           * The complete adapter path was traversed.
           */
          kind: "value";
          /**
           * Unchecked leaf value, still subject to role-reference validation.
           */
          value: unknown;
      }
    | {
          /**
           * A configured intermediate value did not support the next path segment.
           */
          kind: "invalid";
      };

/**
 * Reads one adapter path without treating malformed intermediate values as leaves.
 * Absent optional properties and empty arrays at wildcard segments produce no
 * results. Property access errors, including unknown preview values, propagate
 * without being caught.
 */
function readPathValues(value: unknown, path: readonly string[]): PathResult[] {
    if (value === undefined) {
        return [];
    }
    if (path.length === 0) {
        return [{ kind: "value", value }];
    }
    const [segment, ...remaining] = path;
    if (segment === "*") {
        if (!Array.isArray(value)) {
            return [{ kind: "invalid" }];
        }
        return value.flatMap((item) => readPathValues(item, remaining));
    }
    if (!isPropertyRecord(value) || !segment) {
        return [{ kind: "invalid" }];
    }
    return readPathValues(value[segment], remaining);
}

/**
 * Returns whether a dependency is an exact supported target for a role value.
 */
function matchesDependency(value: unknown, dependency: PolicyResource, reference: RoleReference): boolean {
    if (typeof value !== "string" || !reference.targetTypes.includes(dependency.type)) {
        return false;
    }
    return reference.targetValueProperties.some((propertyName) => dependency.props[propertyName] === value);
}

/**
 * Validates one role-bearing property on one stack resource.
 */
function validateReference(
    resource: PolicyResource,
    reference: RoleReference,
    reportViolation: (message: string, urn?: string) => void,
): void {
    const rootValue = parseJsonObject(resource.props[reference.dependencyProperty]);
    const values = readPathValues(rootValue, reference.path);
    if (values.length === 0) {
        return;
    }
    const dependencies = resource.propertyDependencies[reference.dependencyProperty] ?? [];
    for (const result of values) {
        if (result.kind === "invalid" || !matchesAnyDependency(result.value, dependencies, reference)) {
            reportViolation(
                `ESCAPE-011: Resource type '${resource.type}' property '${reference.dependencyProperty}' must reference an exact bounded IAM resource declared in the same stack.`,
                resource.urn,
            );
        }
    }
}

/**
 * Returns whether any property dependency exactly matches a role value.
 */
function matchesAnyDependency(
    value: unknown,
    dependencies: readonly PolicyResource[],
    reference: RoleReference,
): boolean {
    return dependencies.some((dependency) => matchesDependency(value, dependency, reference));
}

/**
 * `ESCAPE-011` requires workload roles to be bounded IAM resources in the same stack.
 */
export const requireSameStackWorkloadRoles: StackValidationPolicy = {
    name: "escape-011-require-same-stack-workload-roles",
    description: "Workload service roles must be bounded IAM resources declared in the same stack.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Validates each supported workload role and Batch instance-profile relationship.
     */
    validateStack: (args, reportViolation) => {
        for (const resource of args.resources) {
            for (const reference of roleReferencesByResourceType[resource.type] ?? []) {
                validateReference(resource, reference, reportViolation);
            }
        }
    },
};
