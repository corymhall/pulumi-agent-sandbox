import type { PolicyResource, StackValidationPolicy } from "@pulumi/policy";
import { UnknownValueError } from "@pulumi/policy";

import { isPropertyRecord } from "../readProperty";

/**
 * One role-bearing property and the same-stack resource type that it must reference.
 */
interface RoleReference {
    /**
     * Optional predicate permitting an AWS-managed default value computed without caller input.
     */
    readonly allowedDefaultValue?: (value: unknown) => boolean;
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
 * IAM instance-profile resource types supported by the bounded IAM policies.
 */
const instanceProfileTypes = ["aws:iam/instanceProfile:InstanceProfile", "aws-native:iam:InstanceProfile"] as const;

/**
 * Sentinel returned when a JSON-encoded property cannot be parsed, ensuring invalid traversal.
 */
const malformedJsonSentinel: unique symbol = Symbol("malformedJson");

/**
 * Provider adapters for direct and nested workload, service, and IAM attachment role properties.
 */
const roleReferencesByResourceType: Readonly<Record<string, readonly RoleReference[]>> = {
    "aws:lambda/function:Function": [role("role")],
    "aws-native:lambda:Function": [role("role")],
    "aws:ecs/capacityProvider:CapacityProvider": ecsCapacityProviderRoleReferences(),
    "aws-native:ecs:CapacityProvider": ecsCapacityProviderRoleReferences(),
    "aws:ecs/taskDefinition:TaskDefinition": [role("executionRoleArn"), role("taskRoleArn")],
    "aws:ecs/daemonTaskDefinition:DaemonTaskDefinition": [role("executionRoleArn"), role("taskRoleArn")],
    "aws:ecs/expressGatewayService:ExpressGatewayService": [
        role("executionRoleArn"),
        role("infrastructureRoleArn"),
        role("taskRoleArn"),
    ],
    "aws:ecs/service:Service": [
        roleOrNamedRole("iamRole", isDefaultEcsServiceRole),
        ...ecsServiceNestedRoleReferences("volumeConfiguration", []),
    ],
    "aws-native:ecs:Service": [
        roleOrNamedRole("role", isDefaultEcsServiceRole),
        ...ecsServiceNestedRoleReferences("volumeConfigurations", ["*"]),
    ],
    "aws:cloudwatch/eventRule:EventRule": [role("roleArn")],
    "aws:cloudwatch/eventTarget:EventTarget": [role("roleArn")],
    "aws-native:events:Rule": [role("roleArn"), nestedRole("targets", ["*", "roleArn"])],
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
        role("iamFleetRole"),
        nestedProfile("launchSpecifications", ["*", "iamInstanceProfileArn"]),
        nestedNamedProfile("launchSpecifications", ["*", "iamInstanceProfile"]),
    ],
    "aws-native:autoscaling:LaunchConfiguration": [profile("iamInstanceProfile")],
    "aws-native:ec2:Instance": [profile("iamInstanceProfile")],
    "aws-native:ec2:LaunchTemplate": nestedProfileValues("launchTemplateData", ["iamInstanceProfile"]),
    "aws-native:ec2:SpotFleet": [
        nestedRole("spotFleetRequestConfigData", ["iamFleetRole"]),
        nestedProfile("spotFleetRequestConfigData", ["launchSpecifications", "*", "iamInstanceProfile", "arn"]),
        nestedNamedProfile("spotFleetRequestConfigData", ["launchSpecifications", "*", "iamInstanceProfile", "name"]),
    ],
    "aws:s3/bucket:Bucket": [nestedRole("replicationConfiguration", ["role"])],
    "aws:s3/bucketV2:BucketV2": [nestedRole("replicationConfigurations", ["*", "role"])],
    "aws-native:s3:Bucket": [
        nestedRole("replicationConfiguration", ["role"]),
        nestedRole("metadataConfiguration", ["annotationTableConfiguration", "role"]),
    ],
    "aws:sns/topic:Topic": [
        role("applicationFailureFeedbackRoleArn"),
        role("applicationSuccessFeedbackRoleArn"),
        role("firehoseFailureFeedbackRoleArn"),
        role("firehoseSuccessFeedbackRoleArn"),
        role("httpFailureFeedbackRoleArn"),
        role("httpSuccessFeedbackRoleArn"),
        role("lambdaFailureFeedbackRoleArn"),
        role("lambdaSuccessFeedbackRoleArn"),
        role("sqsFailureFeedbackRoleArn"),
        role("sqsSuccessFeedbackRoleArn"),
    ],
    "aws-native:sns:Topic": [
        nestedRole("deliveryStatusLogging", ["*", "failureFeedbackRoleArn"]),
        nestedRole("deliveryStatusLogging", ["*", "successFeedbackRoleArn"]),
    ],
    "aws:sns/topicSubscription:TopicSubscription": [role("subscriptionRoleArn")],
    "aws-native:sns:Subscription": [role("subscriptionRoleArn")],
    "aws:iam/instanceProfile:InstanceProfile": [namedRole("role")],
    "aws:iam/rolePoliciesExclusive:RolePoliciesExclusive": [namedRole("roleName")],
    "aws:iam/rolePolicy:RolePolicy": [namedRole("role")],
    "aws:iam/rolePolicyAttachment:RolePolicyAttachment": [namedRole("role")],
    "aws:iam/rolePolicyAttachmentsExclusive:RolePolicyAttachmentsExclusive": [namedRole("roleName")],
    "aws-native:iam:InstanceProfile": [namedRoles("roles")],
    "aws-native:iam:ManagedPolicy": [namedRoles("roles")],
    "aws-native:iam:RolePolicy": [namedRole("roleName")],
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
 * Recognizes the AWS-managed default ECS service-linked role populated on service outputs.
 */
function isDefaultEcsServiceRole(value: unknown): boolean {
    if (typeof value !== "string") {
        return false;
    }
    return (
        value === "" ||
        value === "AWSServiceRoleForECS" ||
        value === "/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS" ||
        /^arn:aws:iam::[0-9]{12}:role\/aws-service-role\/ecs\.amazonaws\.com\/AWSServiceRoleForECS$/u.test(value)
    );
}

/**
 * Creates an adapter for a role property that accepts either an ARN or role name.
 */
function roleOrNamedRole(propertyName: string, allowedDefaultValue?: (value: unknown) => boolean): RoleReference {
    return {
        ...(allowedDefaultValue === undefined ? {} : { allowedDefaultValue }),
        dependencyProperty: propertyName,
        path: [],
        targetTypes: roleTypes,
        targetValueProperties: ["arn", "name", "roleName"],
    };
}

/**
 * Creates an adapter for one role name property referencing a bounded IAM role.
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
 * Creates an adapter for a list of role names referencing bounded IAM roles.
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
 * Returns role and instance-profile adapters for ECS managed-instances capacity providers.
 */
function ecsCapacityProviderRoleReferences(): readonly RoleReference[] {
    return [
        nestedRole("managedInstancesProvider", ["infrastructureRoleArn"]),
        nestedProfile("managedInstancesProvider", ["instanceLaunchTemplate", "ec2InstanceProfileArn"]),
    ];
}

/**
 * Returns nested role adapters shared by classic and AWS Native ECS services.
 */
function ecsServiceNestedRoleReferences(
    volumeProperty: string,
    volumePrefix: readonly string[],
): readonly RoleReference[] {
    return [
        nestedRole("deploymentConfiguration", ["lifecycleHooks", "*", "roleArn"]),
        nestedRole("loadBalancers", ["*", "advancedConfiguration", "roleArn"]),
        nestedRole("serviceConnectConfiguration", ["services", "*", "tls", "roleArn"]),
        nestedRole(volumeProperty, [...volumePrefix, "managedEbsVolume", "roleArn"]),
        nestedRole("vpcLatticeConfigurations", ["*", "roleArn"]),
    ];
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
 * Parses provider properties that encode a nested object as JSON, returning a sentinel on invalid JSON.
 */
function parseJsonObject(value: unknown): unknown {
    if (typeof value !== "string") {
        return value;
    }
    const trimmed = value.trimStart();
    if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) {
        return value;
    }
    try {
        const parsed: unknown = JSON.parse(value);
        return parsed;
    } catch (error) {
        if (error instanceof SyntaxError) {
            return malformedJsonSentinel;
        }
        throw error;
    }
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
 * results. When `onUnknownError` is supplied, preview unknown-value errors on array
 * elements are recorded so remaining elements still report known violations.
 */
function readPathValues(
    value: unknown,
    path: readonly string[],
    onUnknownError?: (error: unknown) => void,
): PathResult[] {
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
        const results: PathResult[] = [];
        for (let index = 0; index < value.length; index += 1) {
            try {
                const itemResults = readPathValues(value[index], remaining, onUnknownError);
                for (const result of itemResults) {
                    results.push(result);
                }
            } catch (error) {
                if (onUnknownError && isUnknownPreviewError(error)) {
                    onUnknownError(error);
                    continue;
                }
                throw error;
            }
        }
        return results;
    }
    if (!isPropertyRecord(value) || !segment) {
        return [{ kind: "invalid" }];
    }
    return readPathValues(value[segment], remaining, onUnknownError);
}

/**
 * Returns whether a dependency is an exact supported target for a role or instance-profile value.
 */
function matchesDependency(value: unknown, dependency: PolicyResource, reference: RoleReference): boolean {
    if (typeof value !== "string" || !reference.targetTypes.includes(dependency.type)) {
        return false;
    }
    const hasArnProperty = reference.targetValueProperties.includes("arn");
    const hasNameProperty = reference.targetValueProperties.some((propertyName) => propertyName !== "arn");
    const candidateProperties =
        hasArnProperty && hasNameProperty
            ? value.startsWith("arn:")
                ? ["arn"]
                : reference.targetValueProperties.filter((propertyName) => propertyName !== "arn")
            : reference.targetValueProperties;
    return candidateProperties.some((propertyName) => dependency.props[propertyName] === value);
}

/**
 * Validates one role-bearing property on one stack resource.
 */
function validateReference(
    resource: PolicyResource,
    reference: RoleReference,
    reportViolation: (message: string, urn?: string) => void,
    onUnknownError?: (error: unknown) => void,
): void {
    const rootValue = parseJsonObject(resource.props[reference.dependencyProperty]);
    const values = readPathValues(rootValue, reference.path, onUnknownError);
    if (values.length === 0) {
        return;
    }
    const dependencies = resource.propertyDependencies[reference.dependencyProperty] ?? [];
    for (const result of values) {
        if (result.kind === "value" && reference.allowedDefaultValue?.(result.value)) {
            continue;
        }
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
 * Recognizes preview unknown-value errors from `@pulumi/policy` and test proxies.
 */
function isUnknownPreviewError(error: unknown): boolean {
    return error instanceof UnknownValueError || (error instanceof Error && error.name === "PreviewUnknownError");
}

/**
 * `ESCAPE-011` requires workload, service, and IAM attachment role references to target
 * bounded IAM resources declared in the same stack.
 */
export const requireSameStackWorkloadRoles: StackValidationPolicy = {
    name: "escape-011-require-same-stack-workload-roles",
    description: "Workload service roles must be bounded IAM resources declared in the same stack.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Declare the IAM role or instance profile in the same Pulumi stack and reference its Pulumi output (`role.arn`, `role.name`, `instanceProfile.arn`, or `instanceProfile.name`) directly instead of passing a literal ARN/name or an external role.",
    /**
     * Validates each supported workload, service, instance-profile, and IAM attachment relationship.
     * Unknown preview values defer cleanly after reporting all known violations in the stack.
     */
    validateStack: (args, reportViolation) => {
        let firstUnknownError: unknown;
        /**
         * Preserves the earliest preview unknown-value error without shadowing later known violations.
         */
        const recordUnknownError = (error: unknown): void => {
            firstUnknownError ??= error;
        };
        for (const resource of args.resources) {
            for (const reference of roleReferencesByResourceType[resource.type] ?? []) {
                try {
                    validateReference(resource, reference, reportViolation, recordUnknownError);
                } catch (error) {
                    if (isUnknownPreviewError(error)) {
                        recordUnknownError(error);
                        continue;
                    }
                    throw error;
                }
            }
        }
        if (firstUnknownError !== undefined) {
            throw firstUnknownError;
        }
    },
};
