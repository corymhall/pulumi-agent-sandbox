import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { EventRuleArgs } from "@pulumi/aws/cloudwatch";
import type { SpotFleetRequestArgs } from "@pulumi/aws/ec2";
import type { CapacityProviderArgs, ServiceArgs } from "@pulumi/aws/ecs";
import type { BucketArgs, BucketV2Args } from "@pulumi/aws/s3";
import type { TopicArgs, TopicSubscriptionArgs } from "@pulumi/aws/sns";
import type { PolicyResource, StackValidationArgs } from "@pulumi/policy";
import { UnknownValueError, unknownCheckingProxy as sdkUnknownCheckingProxy } from "@pulumi/policy";

import { PreviewUnknownError, unknownCheckingProxy, unknownPreviewValue } from "../testing/resourceValidation";
import { requireSameStackWorkloadRoles } from "./requireSameStackWorkloadRoles";

/**
 * Pulumi's internal preview unknown-string sentinel used by `@pulumi/policy`'s `unknownCheckingProxy`.
 */
const sdkUnknownStringSentinel = "04da6b54-80e4-46f7-96ec-b56ff0331ba9";

/**
 * Domain shape for positive AWS Native EventBridge rule fixtures.
 */
interface NativeEventRuleProps extends Record<string, unknown> {
    /**
     * IAM role ARN assumed by EventBridge for rule evaluation.
     */
    roleArn: string;
    /**
     * Configured rule targets, each with a required ID and destination ARN.
     */
    targets: readonly {
        /**
         * Unique target identifier within the rule.
         */
        id: string;
        /**
         * Target AWS resource ARN.
         */
        arn: string;
        /**
         * Optional IAM role ARN for cross-service delivery.
         */
        roleArn?: string;
    }[];
}

/**
 * Domain shape for positive AWS Native EC2 Spot Fleet fixtures.
 */
interface NativeSpotFleetProps extends Record<string, unknown> {
    /**
     * Required Spot Fleet request configuration block.
     */
    spotFleetRequestConfigData: {
        /**
         * IAM fleet role ARN.
         */
        iamFleetRole: string;
        /**
         * Requested target capacity.
         */
        targetCapacity: number;
    };
}

/**
 * Domain shape for positive AWS Native ECS capacity provider fixtures.
 */
interface NativeEcsCapacityProviderProps extends Record<string, unknown> {
    /**
     * Managed Instances provider configuration.
     */
    managedInstancesProvider: {
        /**
         * Infrastructure IAM role ARN.
         */
        infrastructureRoleArn: string;
        /**
         * Instance launch template settings including the EC2 instance profile ARN.
         */
        instanceLaunchTemplate: {
            /**
             * Instance profile ARN attached to managed instances.
             */
            ec2InstanceProfileArn: string;
            /**
             * Required VPC subnet configuration.
             */
            networkConfiguration: {
                /**
                 * Subnets where managed instances launch.
                 */
                subnets: readonly string[];
            };
        };
    };
}

/**
 * Domain shape for positive AWS Native ECS service fixtures with nested workload roles.
 */
interface NativeEcsServiceProps extends Record<string, unknown> {
    /**
     * Optional ECS service IAM role ARN or name.
     */
    role?: string;
    /**
     * Service volume configurations with managed EBS role references.
     */
    volumeConfigurations?: readonly {
        /**
         * Volume name matching the task definition.
         */
        name: string;
        /**
         * Managed EBS configuration referencing the service IAM role.
         */
        managedEbsVolume: {
            /**
             * IAM role ARN used by ECS to manage EBS volumes.
             */
            roleArn: string;
        };
    }[];
    /**
     * VPC Lattice configurations referencing the service IAM role.
     */
    vpcLatticeConfigurations?: readonly {
        /**
         * Container port mapping name.
         */
        portName: string;
        /**
         * IAM role ARN used for VPC Lattice association.
         */
        roleArn: string;
        /**
         * VPC Lattice target group ARN.
         */
        targetGroupArn: string;
    }[];
}

/**
 * Domain shape for positive AWS Native S3 bucket fixtures with replication and metadata roles.
 */
interface NativeS3BucketProps extends Record<string, unknown> {
    /**
     * Replication configuration including destination rules and IAM role.
     */
    replicationConfiguration?: {
        /**
         * IAM role ARN assumed by S3 replication.
         */
        role: string;
        /**
         * Required replication rules.
         */
        rules: readonly {
            /**
             * Replication rule status.
             */
            status: "Enabled" | "Disabled";
            /**
             * Destination bucket configuration.
             */
            destination: {
                /**
                 * Destination bucket ARN.
                 */
                bucket: string;
            };
        }[];
    };
    /**
     * S3 Metadata journal and inventory table configuration.
     */
    metadataConfiguration?: {
        /**
         * Optional annotation table configuration with an IAM role.
         */
        annotationTableConfiguration?: {
            /**
             * S3 table annotation encryption/role configuration status.
             */
            s3BucketDestination?: {
                /**
                 * Destination bucket ARN.
                 */
                bucketArn: string;
            };
            /**
             * IAM role ARN for S3 Metadata annotation processing.
             */
            role: string;
        };
    };
}

/**
 * Domain shape for positive AWS Native SNS topic delivery logging fixtures.
 */
interface NativeSnsTopicProps extends Record<string, unknown> {
    /**
     * Delivery status logging entries for supported SNS protocols.
     */
    deliveryStatusLogging: readonly {
        /**
         * SNS delivery protocol.
         */
        protocol: "http/s" | "sqs" | "lambda" | "firehose" | "application";
        /**
         * IAM role ARN for failed deliveries.
         */
        failureFeedbackRoleArn?: string;
        /**
         * IAM role ARN for successful deliveries.
         */
        successFeedbackRoleArn?: string;
    }[];
}

/**
 * Domain shape for positive AWS Native SNS subscription fixtures.
 */
interface NativeSnsSubscriptionProps extends Record<string, unknown> {
    /**
     * Topic ARN subscribed to.
     */
    topicArn: string;
    /**
     * Delivery protocol.
     */
    protocol: string;
    /**
     * Endpoint receiving notifications.
     */
    endpoint: string;
    /**
     * Optional IAM role ARN for Firehose delivery.
     */
    subscriptionRoleArn?: string;
}

/**
 * Keeps the supplied property type while providing the complete SDK resource envelope.
 * Properties describe only the fields used by each test, not a complete provider resource.
 */
type ResourceFixture<TProps extends Record<string, unknown>> = Omit<PolicyResource, "props"> & {
    /**
     * Original fixture properties, without the SDK's arbitrary value type.
     */
    props: TProps;
};

/**
 * Fails if the policy starts using an SDK operation that these fixtures do not implement.
 */
function unsupportedSdkOperation(): never {
    throw new Error("This fixture does not implement the requested SDK operation.");
}

/**
 * Creates a complete SDK envelope without discarding the supplied property types.
 * Raw and malformed property values remain permitted at this test input boundary.
 */
function resource<TProps extends Record<string, unknown>>(
    type: string,
    name: string,
    props: TProps,
    propertyDependencies: Record<string, PolicyResource[]> = {},
): ResourceFixture<TProps> {
    return {
        type,
        name,
        props,
        urn: `urn:pulumi:dev::test::${type}::${name}`,
        propertyDependencies,
        dependencies: [],
        opts: {
            protect: false,
            ignoreChanges: [],
            aliases: [],
            customTimeouts: { createSeconds: 0, updateSeconds: 0, deleteSeconds: 0 },
            additionalSecretOutputs: [],
        },
        isType: unsupportedSdkOperation,
        asType: unsupportedSdkOperation,
    };
}

/**
 * Runs `ESCAPE-011` against test stack resources.
 */
async function violations(resources: PolicyResource[]): Promise<string[]> {
    const result: string[] = [];
    const args = {
        resources,
        stackTags: new Map<string, string>(),
        getConfig: unsupportedSdkOperation,
        notApplicable: unsupportedSdkOperation,
    } satisfies StackValidationArgs;
    await requireSameStackWorkloadRoles.validateStack(args, (message: string) => result.push(message));
    return result;
}

/**
 * Creates nested EKS and Batch role inputs in each provider's property format.
 */
function nestedRoleResources(roleArns: string[], dependencies: PolicyResource[] = []): PolicyResource[] {
    const resources: PolicyResource[] = ["aws:eks/addon:Addon", "aws-native:eks:Addon"].map((type) =>
        resource(
            type,
            "addon",
            {
                podIdentityAssociations: roleArns.map((roleArn, index) => ({
                    roleArn,
                    serviceAccount: `app-${index}`,
                })),
            },
            { podIdentityAssociations: dependencies },
        ),
    );
    for (const type of ["aws:batch/jobDefinition:JobDefinition", "aws-native:batch:JobDefinition"]) {
        for (const form of ["container", "ecsProperties"]) {
            for (const roleProperty of ["executionRoleArn", form === "container" ? "jobRoleArn" : "taskRoleArn"]) {
                const nodeProperties = {
                    numNodes: roleArns.length,
                    mainNode: 0,
                    nodeRangeProperties: roleArns.map((arn, index) => ({
                        targetNodes: String(index),
                        [form]:
                            form === "container"
                                ? { image: "example", [roleProperty]: arn }
                                : {
                                      taskProperties: [
                                          { containers: [{ image: "example", name: "app" }], [roleProperty]: arn },
                                      ],
                                  },
                    })),
                };
                resources.push(
                    resource(
                        type,
                        `${form}-${roleProperty}`,
                        { nodeProperties: type.startsWith("aws:") ? JSON.stringify(nodeProperties) : nodeProperties },
                        { nodeProperties: dependencies },
                    ),
                );
            }
        }
    }
    return resources;
}

void test("ESCAPE-011 accepts exact dependencies for nested EKS and Batch roles", async () => {
    const first = resource("aws:iam/role:Role", "first", { arn: "arn:aws:iam::123456789012:role/sandbox-first" });
    const second = resource("aws-native:iam:Role", "second", { arn: "arn:aws:iam::123456789012:role/sandbox-second" });
    const workloads = nestedRoleResources([first.props.arn, second.props.arn], [first, second]);
    assert.deepEqual(await violations([first, second, ...workloads]), []);
});

void test("ESCAPE-011 rejects nested role literals even when the role is in the stack", async () => {
    const role = resource("aws:iam/role:Role", "role", { arn: "arn:aws:iam::123456789012:role/sandbox-role" });
    for (const workload of nestedRoleResources([role.props.arn])) {
        assert.equal((await violations([role, workload])).length, 1, `${workload.type} ${workload.name}`);
    }
});

void test("ESCAPE-011 checks every nested role against its property dependencies", async () => {
    const role = resource("aws:iam/role:Role", "role", { arn: "arn:aws:iam::123456789012:role/sandbox-role" });
    for (const workload of nestedRoleResources([role.props.arn, "arn:aws:iam::123456789012:role/protected"], [role])) {
        assert.equal((await violations([role, workload])).length, 1, `${workload.type} ${workload.name}`);
    }
});

void test("ESCAPE-011 rejects incomplete object paths even when the value matches a dependency", async () => {
    const role = resource("aws:iam/role:Role", "role", { arn: "arn:aws:iam::123456789012:role/sandbox-role" });
    for (const type of ["aws:batch/jobDefinition:JobDefinition", "aws-native:batch:JobDefinition"]) {
        for (const containerProperties of [role.props.arn, 42, null, []]) {
            const job = resource(type, "malformed-container", { containerProperties }, { containerProperties: [role] });
            const message = `ESCAPE-011: Resource type '${type}' property 'containerProperties' must reference an exact bounded IAM resource declared in the same stack.`;
            // Both executionRoleArn and jobRoleArn paths encounter the invalid container.
            assert.deepEqual(await violations([role, job]), [message, message]);
        }
        const validJob = resource(
            type,
            "valid-container",
            {
                containerProperties:
                    type === "aws:batch/jobDefinition:JobDefinition"
                        ? JSON.stringify({ executionRoleArn: role.props.arn })
                        : { executionRoleArn: role.props.arn },
            },
            { containerProperties: [role] },
        );
        assert.deepEqual(await violations([role, validJob]), []);
    }
});

void test("ESCAPE-011 rejects incomplete array paths and malformed array elements", async () => {
    const role = resource("aws:iam/role:Role", "role", { arn: "arn:aws:iam::123456789012:role/sandbox-role" });
    for (const type of ["aws:eks/addon:Addon", "aws-native:eks:Addon"]) {
        for (const podIdentityAssociations of [
            role.props.arn,
            { roleArn: role.props.arn },
            [role.props.arn],
            [null],
            [42],
            [[{ roleArn: role.props.arn }]],
            [{ roleArn: role.props.arn }, role.props.arn],
        ]) {
            const addon = resource(
                type,
                "malformed-associations",
                { podIdentityAssociations },
                { podIdentityAssociations: [role] },
            );
            assert.deepEqual(await violations([role, addon]), [
                `ESCAPE-011: Resource type '${type}' property 'podIdentityAssociations' must reference an exact bounded IAM resource declared in the same stack.`,
            ]);
        }
        for (const props of [{}, { podIdentityAssociations: [] }, { podIdentityAssociations: [{}] }]) {
            assert.deepEqual(await violations([resource(type, "absent-role", props)]), []);
        }
    }
});

void test("ESCAPE-011 ignores absent optional nested roles", async () => {
    for (const workload of nestedRoleResources([])) {
        assert.deepEqual(await violations([workload]), []);
    }
    for (const type of ["aws:batch/jobDefinition:JobDefinition", "aws-native:batch:JobDefinition"]) {
        const nodeProperties = {
            numNodes: 1,
            mainNode: 0,
            nodeRangeProperties: [{ targetNodes: "0:", container: { image: "example" } }],
        };
        assert.deepEqual(
            await violations([
                resource(type, "job", {
                    nodeProperties: type.startsWith("aws:") ? JSON.stringify(nodeProperties) : nodeProperties,
                }),
            ]),
            [],
        );
    }
});

void test("ESCAPE-011 propagates unknown nested EKS and Batch role values", async () => {
    const unknown = new Error("unknown role value");
    const roleFields = Object.defineProperties(
        {},
        Object.fromEntries(
            ["roleArn", "jobRoleArn", "executionRoleArn", "taskRoleArn"].map((key) => [
                key,
                {
                    get: () => {
                        throw unknown;
                    },
                },
            ]),
        ),
    );
    const workloads = [
        ...["aws:eks/addon:Addon", "aws-native:eks:Addon"].map((type) =>
            resource(type, "addon", { podIdentityAssociations: [roleFields] }),
        ),
        resource("aws-native:batch:JobDefinition", "container", {
            nodeProperties: { nodeRangeProperties: [{ container: roleFields }] },
        }),
        resource("aws-native:batch:JobDefinition", "ecs", {
            nodeProperties: { nodeRangeProperties: [{ ecsProperties: { taskProperties: [roleFields] } }] },
        }),
        resource(
            "aws:batch/jobDefinition:JobDefinition",
            "job",
            Object.defineProperty({}, "nodeProperties", {
                get: () => {
                    throw unknown;
                },
            }),
        ),
    ];
    for (const workload of workloads) {
        await assert.rejects(violations([workload]), (error: unknown) => error === unknown);
    }
});

void test("ESCAPE-011 accepts an exact same-stack Lambda role", async () => {
    const role = resource("aws:iam/role:Role", "role", { arn: "arn:aws:iam::123456789012:role/sandbox-lambda" });
    const fn = resource("aws:lambda/function:Function", "function", { role: role.props.arn }, { role: [role] });
    assert.deepEqual(await violations([role, fn]), []);
});

void test("ESCAPE-011 rejects literal and mismatched workload role ARNs", async () => {
    const role = resource("aws:iam/role:Role", "role", { arn: "arn:aws:iam::123456789012:role/sandbox-role" });
    const literal = resource("aws:lambda/function:Function", "literal", {
        role: "arn:aws:iam::123456789012:role/protected-role",
    });
    const disguised = resource(
        "aws:lambda/function:Function",
        "disguised",
        { role: "arn:aws:iam::123456789012:role/protected-role" },
        { role: [role] },
    );
    assert.equal((await violations([role, literal, disguised])).length, 2);
});

void test("ESCAPE-011 validates each ECS and EKS role property", async () => {
    const role = resource("aws-native:iam:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-workload",
    });
    const task = resource(
        "aws-native:ecs:TaskDefinition",
        "task",
        { executionRoleArn: role.props.arn, taskRoleArn: role.props.arn },
        { executionRoleArn: [role], taskRoleArn: [role] },
    );
    const nodeGroup = resource(
        "aws:eks/nodeGroup:NodeGroup",
        "nodes",
        { nodeRoleArn: role.props.arn },
        { nodeRoleArn: [role] },
    );
    assert.deepEqual(await violations([role, task, nodeGroup]), []);
});

void test("ESCAPE-011 follows the Batch instance-profile chain", async () => {
    const role = resource("aws:iam/role:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-batch-node",
        name: "sandbox-batch-node",
    });
    const profile = resource(
        "aws:iam/instanceProfile:InstanceProfile",
        "profile",
        { arn: "arn:aws:iam::123456789012:instance-profile/sandbox-batch", role: role.props.name },
        { role: [role] },
    );
    const environment = resource(
        "aws:batch/computeEnvironment:ComputeEnvironment",
        "environment",
        { computeResources: { instanceRole: profile.props.arn } },
        { computeResources: [profile] },
    );
    assert.deepEqual(await violations([role, profile, environment]), []);
});

void test("ESCAPE-011 follows direct EC2 instance-profile chains", async () => {
    const role = resource("aws:iam/role:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-ec2",
        name: "sandbox-ec2",
    });
    const profile = resource(
        "aws:iam/instanceProfile:InstanceProfile",
        "profile",
        {
            arn: "arn:aws:iam::123456789012:instance-profile/sandbox-ec2",
            name: "sandbox-ec2",
            role: role.props.name,
        },
        { role: [role] },
    );
    const workloads = [
        "aws:ec2/instance:Instance",
        "aws:ec2/launchConfiguration:LaunchConfiguration",
        "aws:ec2/spotInstanceRequest:SpotInstanceRequest",
        "aws-native:autoscaling:LaunchConfiguration",
        "aws-native:ec2:Instance",
    ].map((type, index) =>
        resource(
            type,
            `workload-${index}`,
            { iamInstanceProfile: profile.props.name },
            { iamInstanceProfile: [profile] },
        ),
    );
    assert.deepEqual(await violations([role, profile, ...workloads]), []);
});

void test("ESCAPE-011 follows launch-template and Spot Fleet instance-profile chains", async () => {
    const role = resource("aws-native:iam:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-fleet",
        roleName: "sandbox-fleet",
    });
    const profile = resource(
        "aws-native:iam:InstanceProfile",
        "profile",
        {
            arn: "arn:aws:iam::123456789012:instance-profile/sandbox-fleet",
            instanceProfileName: "sandbox-fleet",
            roles: [role.props.roleName],
        },
        { roles: [role] },
    );
    const resources = [
        resource(
            "aws:ec2/launchTemplate:LaunchTemplate",
            "launch-template",
            { iamInstanceProfile: { arn: profile.props.arn } },
            { iamInstanceProfile: [profile] },
        ),
        resource(
            "aws-native:ec2:LaunchTemplate",
            "native-launch-template",
            { launchTemplateData: { iamInstanceProfile: { name: profile.props.instanceProfileName } } },
            { launchTemplateData: [profile] },
        ),
        resource(
            "aws:ec2/spotFleetRequest:SpotFleetRequest",
            "spot-fleet",
            { launchSpecifications: [{ iamInstanceProfileArn: profile.props.arn }] },
            { launchSpecifications: [profile] },
        ),
        resource(
            "aws-native:ec2:SpotFleet",
            "native-spot-fleet",
            {
                spotFleetRequestConfigData: {
                    launchSpecifications: [{ iamInstanceProfile: { arn: profile.props.arn } }],
                },
            },
            { spotFleetRequestConfigData: [profile] },
        ),
    ];
    assert.deepEqual(await violations([role, profile, ...resources]), []);
});

void test("ESCAPE-011 rejects literal EC2 instance-profile values", async () => {
    const resources = [
        resource("aws:ec2/instance:Instance", "instance", { iamInstanceProfile: "external-profile" }),
        resource("aws:ec2/launchTemplate:LaunchTemplate", "template", {
            iamInstanceProfile: { name: "external-profile" },
        }),
        resource("aws:ec2/spotFleetRequest:SpotFleetRequest", "fleet", {
            launchSpecifications: [
                { iamInstanceProfileArn: "arn:aws:iam::123456789012:instance-profile/external-profile" },
            ],
        }),
    ];
    assert.equal((await violations(resources)).length, resources.length);
});

void test("ESCAPE-011 validates nested Batch and App Runner roles", async () => {
    const role = resource("aws:iam/role:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-execution",
    });
    const job = resource(
        "aws:batch/jobDefinition:JobDefinition",
        "job",
        { containerProperties: JSON.stringify({ executionRoleArn: role.props.arn, jobRoleArn: role.props.arn }) },
        { containerProperties: [role] },
    );
    const service = resource(
        "aws:apprunner/service:Service",
        "service",
        { instanceConfiguration: { instanceRoleArn: role.props.arn } },
        { instanceConfiguration: [role] },
    );
    assert.deepEqual(await violations([role, job, service]), []);
});

void test("ESCAPE-011 ignores resources without configured workload roles", async () => {
    assert.deepEqual(
        await violations([resource("aws:ecs/taskDefinition:TaskDefinition", "task", { family: "test" })]),
        [],
    );
    assert.deepEqual(
        await violations([resource("aws-native:iam:ManagedPolicy", "policy", { policyDocument: {} })]),
        [],
    );
});

void test("ESCAPE-011 validates auto-named same-stack IAM role attachments and EventBridge/ECS service roles", async () => {
    const awsRole = resource("aws:iam/role:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/repro-role-abc123",
        name: "repro-role-abc123",
    });
    const nativeRole = resource("aws-native:iam:Role", "native-role", {
        arn: "arn:aws:iam::123456789012:role/repro-native-xyz",
        roleName: "repro-native-xyz",
    });
    const valid = [
        resource("aws:iam/rolePolicy:RolePolicy", "rp", { role: awsRole.props.name }, { role: [awsRole] }),
        resource(
            "aws:iam/rolePolicyAttachment:RolePolicyAttachment",
            "rpa",
            { role: awsRole.props.name },
            { role: [awsRole] },
        ),
        resource(
            "aws:iam/rolePoliciesExclusive:RolePoliciesExclusive",
            "rpe",
            { roleName: awsRole.props.name },
            { roleName: [awsRole] },
        ),
        resource(
            "aws:iam/rolePolicyAttachmentsExclusive:RolePolicyAttachmentsExclusive",
            "rpae",
            { roleName: awsRole.props.name },
            { roleName: [awsRole] },
        ),
        resource(
            "aws-native:iam:RolePolicy",
            "nrp",
            { roleName: nativeRole.props.roleName },
            { roleName: [nativeRole] },
        ),
        resource(
            "aws-native:iam:ManagedPolicy",
            "nmp",
            { roles: [nativeRole.props.roleName] },
            { roles: [nativeRole] },
        ),
        resource(
            "aws:cloudwatch/eventTarget:EventTarget",
            "evt",
            { roleArn: awsRole.props.arn },
            { roleArn: [awsRole] },
        ),
        resource("aws:ecs/service:Service", "ecs", { iamRole: awsRole.props.arn }, { iamRole: [awsRole] }),
        resource("aws-native:ecs:Service", "necs", { role: nativeRole.props.arn }, { role: [nativeRole] }),
        resource("aws-native:ecs:Service", "necs-by-name", { role: nativeRole.props.roleName }, { role: [nativeRole] }),
    ];
    assert.deepEqual(await violations([awsRole, nativeRole, ...valid]), []);

    const literalViolations = [
        resource("aws:iam/rolePolicy:RolePolicy", "rp-lit", { role: "existing-admin-role" }),
        resource("aws:iam/rolePolicyAttachment:RolePolicyAttachment", "rpa-lit", { role: "existing-admin-role" }),
        resource("aws:iam/rolePoliciesExclusive:RolePoliciesExclusive", "rpe-lit", { roleName: "existing-admin-role" }),
        resource("aws:iam/rolePolicyAttachmentsExclusive:RolePolicyAttachmentsExclusive", "rpae-lit", {
            roleName: "existing-admin-role",
        }),
        resource("aws-native:iam:RolePolicy", "nrp-lit", { roleName: "existing-admin-role" }),
        resource("aws-native:iam:ManagedPolicy", "nmp-lit", { roles: ["existing-admin-role"] }),
        resource("aws:cloudwatch/eventTarget:EventTarget", "evt-lit", {
            roleArn: "arn:aws:iam::123456789012:role/existing-admin-role",
        }),
        resource("aws:ecs/service:Service", "ecs-lit", {
            iamRole: "arn:aws:iam::123456789012:role/existing-admin-role",
        }),
        resource("aws-native:ecs:Service", "necs-lit", {
            role: "arn:aws:iam::123456789012:role/existing-admin-role",
        }),
    ];
    assert.equal((await violations(literalViolations)).length, literalViolations.length);
});

void test("ESCAPE-011 continues validating later resources when an earlier role is unknown on preview", async () => {
    const unknownFn = resource(
        "aws:lambda/function:Function",
        "unknown-fn",
        unknownCheckingProxy({ role: unknownPreviewValue }),
    );
    const literalAttachment = resource("aws:iam/rolePolicyAttachment:RolePolicyAttachment", "evil-attach", {
        role: "preexisting-admin-role",
    });
    const reported: string[] = [];
    await assert.rejects(async () => {
        await requireSameStackWorkloadRoles.validateStack(
            {
                resources: [unknownFn, literalAttachment],
                stackTags: new Map<string, string>(),
                getConfig: unsupportedSdkOperation,
                notApplicable: unsupportedSdkOperation,
            },
            (message: string) => reported.push(message),
        );
    }, PreviewUnknownError);
    assert.equal(reported.length, 1);
    assert.match(reported[0] ?? "", /rolePolicyAttachment/);
});

void test("ESCAPE-011 recognizes real @pulumi/policy UnknownValueError and unknown array elements on preview", async () => {
    const sdkUnknownFn = resource(
        "aws:lambda/function:Function",
        "sdk-unknown-fn",
        sdkUnknownCheckingProxy({ role: sdkUnknownStringSentinel }),
    );
    const literalRule = resource("aws:cloudwatch/eventRule:EventRule", "late-rule", {
        roleArn: "arn:aws:iam::123456789012:role/existing-admin",
    });
    const sdkReported: string[] = [];
    await assert.rejects(async () => {
        await requireSameStackWorkloadRoles.validateStack(
            {
                resources: [sdkUnknownFn, literalRule],
                stackTags: new Map<string, string>(),
                getConfig: unsupportedSdkOperation,
                notApplicable: unsupportedSdkOperation,
            },
            (message: string) => sdkReported.push(message),
        );
    }, UnknownValueError);
    assert.equal(sdkReported.length, 1);
    assert.match(sdkReported[0] ?? "", /eventRule/);

    const mixedTargetsRule = resource(
        "aws-native:events:Rule",
        "mixed-targets",
        sdkUnknownCheckingProxy({
            targets: [
                { id: "pending", arn: "arn:aws:sqs:us-east-2:123456789012:q", roleArn: sdkUnknownStringSentinel },
                {
                    id: "literal-bad",
                    arn: "arn:aws:sqs:us-east-2:123456789012:q2",
                    roleArn: "arn:aws:iam::123456789012:role/CoworkerAdmin",
                },
            ],
        }),
    );
    const mixedManagedPolicy = resource(
        "aws-native:iam:ManagedPolicy",
        "mixed-policy",
        sdkUnknownCheckingProxy({
            roles: [sdkUnknownStringSentinel, "CoworkerAdmin"],
        }),
    );
    const arrayReported: string[] = [];
    await assert.rejects(async () => {
        await requireSameStackWorkloadRoles.validateStack(
            {
                resources: [mixedTargetsRule, mixedManagedPolicy],
                stackTags: new Map<string, string>(),
                getConfig: unsupportedSdkOperation,
                notApplicable: unsupportedSdkOperation,
            },
            (message: string) => arrayReported.push(message),
        );
    }, UnknownValueError);
    assert.equal(arrayReported.length, 2);
    assert.match(arrayReported[0] ?? "", /aws-native:events:Rule/);
    assert.match(arrayReported[1] ?? "", /aws-native:iam:ManagedPolicy/);
});

void test("ESCAPE-011 permits AWS-managed default ECS service-linked roles while rejecting custom roles", async () => {
    const allowedDefaults = [
        "",
        "AWSServiceRoleForECS",
        "/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS",
        "arn:aws:iam::123456789012:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS",
    ];
    for (const defaultRole of allowedDefaults) {
        assert.deepEqual(
            await violations([resource("aws:ecs/service:Service", "ecs-default", { iamRole: defaultRole })]),
            [],
        );
        assert.deepEqual(
            await violations([resource("aws-native:ecs:Service", "necs-default", { role: defaultRole })]),
            [],
        );
    }

    const rejectedRoles = [
        "existing-custom-role",
        "/aws-service-role/ecs.amazonaws.com/OtherRole",
        "arn:aws:iam::123456789012:role/existing-custom-role",
    ];
    for (const badRole of rejectedRoles) {
        assert.equal(
            (await violations([resource("aws:ecs/service:Service", "ecs-bad", { iamRole: badRole })])).length,
            1,
        );
        assert.equal((await violations([resource("aws-native:ecs:Service", "necs-bad", { role: badRole })])).length, 1);
    }
});

void test("ESCAPE-011 reports malformed JSON strings instead of throwing SyntaxError", async () => {
    const malformed = resource("aws:batch/jobDefinition:JobDefinition", "bad-json", {
        containerProperties: "{malformed",
    });
    const result = await violations([malformed]);
    assert.equal(result.length, 2);
});

void test("ESCAPE-011 matches instance profile name on preview even when arn is unknown", async () => {
    const role = resource("aws:iam/role:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-ec2",
        name: "sandbox-ec2",
    });
    const profile = resource(
        "aws:iam/instanceProfile:InstanceProfile",
        "profile",
        unknownCheckingProxy({
            arn: unknownPreviewValue,
            name: "sandbox-ec2",
            role: role.props.name,
        }),
        { role: [role] },
    );
    const instance = resource(
        "aws:ec2/instance:Instance",
        "vm",
        { iamInstanceProfile: "sandbox-ec2" },
        { iamInstanceProfile: [profile] },
    );
    assert.deepEqual(await violations([role, profile, instance]), []);
});

void test("ESCAPE-011 validates EventBridge rules, SpotFleet roles, ECS CapacityProvider/Service nested roles, and S3 replication roles", async () => {
    const role = resource("aws:iam/role:Role", "role", {
        arn: "arn:aws:iam::123456789012:role/sandbox-service",
        name: "sandbox-service",
    });
    const profile = resource(
        "aws:iam/instanceProfile:InstanceProfile",
        "profile",
        {
            arn: "arn:aws:iam::123456789012:instance-profile/sandbox-fleet",
            name: "sandbox-fleet",
            role: role.props.name,
        },
        { role: [role] },
    );
    const valid: PolicyResource[] = [
        resource("aws:cloudwatch/eventRule:EventRule", "ev-rule", { roleArn: role.props.arn } satisfies EventRuleArgs, {
            roleArn: [role],
        }),
        resource(
            "aws-native:events:Rule",
            "native-rule",
            {
                roleArn: role.props.arn,
                targets: [{ id: "t1", arn: "arn:aws:sqs:us-east-2:123456789012:q", roleArn: role.props.arn }],
            } satisfies NativeEventRuleProps,
            { roleArn: [role], targets: [role] },
        ),
        resource(
            "aws:ec2/spotFleetRequest:SpotFleetRequest",
            "sfr",
            {
                iamFleetRole: role.props.arn,
                targetCapacity: 1,
                launchSpecifications: [
                    {
                        ami: "ami-0123456789abcdef0",
                        instanceType: "t3.micro",
                        iamInstanceProfile: profile.props.name,
                    },
                ],
            } satisfies SpotFleetRequestArgs,
            { iamFleetRole: [role], launchSpecifications: [profile] },
        ),
        resource(
            "aws-native:ec2:SpotFleet",
            "native-sfr",
            {
                spotFleetRequestConfigData: { iamFleetRole: role.props.arn, targetCapacity: 1 },
            } satisfies NativeSpotFleetProps,
            { spotFleetRequestConfigData: [role] },
        ),
        resource(
            "aws:ecs/capacityProvider:CapacityProvider",
            "ecs-cp",
            {
                managedInstancesProvider: {
                    infrastructureRoleArn: role.props.arn,
                    instanceLaunchTemplate: {
                        ec2InstanceProfileArn: profile.props.arn,
                        networkConfiguration: { subnets: ["subnet-01234567"] },
                    },
                },
            } satisfies CapacityProviderArgs,
            { managedInstancesProvider: [role, profile] },
        ),
        resource(
            "aws-native:ecs:CapacityProvider",
            "native-ecs-cp",
            {
                managedInstancesProvider: {
                    infrastructureRoleArn: role.props.arn,
                    instanceLaunchTemplate: {
                        ec2InstanceProfileArn: profile.props.arn,
                        networkConfiguration: { subnets: ["subnet-01234567"] },
                    },
                },
            } satisfies NativeEcsCapacityProviderProps,
            { managedInstancesProvider: [role, profile] },
        ),
        resource(
            "aws:ecs/service:Service",
            "ecs-nested",
            {
                deploymentConfiguration: {
                    lifecycleHooks: [
                        {
                            hookTargetArn: "arn:aws:lambda:us-east-2:123456789012:function:hook",
                            lifecycleStages: ["POST_SCALE_UP"],
                            roleArn: role.props.arn,
                        },
                    ],
                },
                loadBalancers: [
                    {
                        containerName: "app",
                        containerPort: 8080,
                        advancedConfiguration: {
                            alternateTargetGroupArn:
                                "arn:aws:elasticloadbalancing:us-east-2:123456789012:targetgroup/alt/1234",
                            productionListenerRule:
                                "arn:aws:elasticloadbalancing:us-east-2:123456789012:listener-rule/app/1/2/3",
                            roleArn: role.props.arn,
                        },
                    },
                ],
                serviceConnectConfiguration: {
                    enabled: true,
                    services: [
                        {
                            portName: "http",
                            tls: {
                                issuerCertAuthority: {
                                    awsPcaAuthorityArn:
                                        "arn:aws:acm-pca:us-east-2:123456789012:certificate-authority/1234",
                                },
                                roleArn: role.props.arn,
                            },
                        },
                    ],
                },
                volumeConfiguration: {
                    name: "data",
                    managedEbsVolume: { roleArn: role.props.arn },
                },
                vpcLatticeConfigurations: [
                    {
                        portName: "http",
                        roleArn: role.props.arn,
                        targetGroupArn: "arn:aws:vpc-lattice:us-east-2:123456789012:targetgroup/tg-1234",
                    },
                ],
            } satisfies ServiceArgs,
            {
                deploymentConfiguration: [role],
                loadBalancers: [role],
                serviceConnectConfiguration: [role],
                volumeConfiguration: [role],
                vpcLatticeConfigurations: [role],
            },
        ),
        resource(
            "aws-native:ecs:Service",
            "native-ecs-nested",
            {
                volumeConfigurations: [{ name: "data", managedEbsVolume: { roleArn: role.props.arn } }],
                vpcLatticeConfigurations: [
                    {
                        portName: "http",
                        roleArn: role.props.arn,
                        targetGroupArn: "arn:aws:vpc-lattice:us-east-2:123456789012:targetgroup/tg-1234",
                    },
                ],
            } satisfies NativeEcsServiceProps,
            { volumeConfigurations: [role], vpcLatticeConfigurations: [role] },
        ),
        resource(
            "aws:s3/bucket:Bucket",
            "s3-rep",
            {
                replicationConfiguration: {
                    role: role.props.arn,
                    rules: [
                        {
                            status: "Enabled",
                            destination: { bucket: "arn:aws:s3:::sandbox-replica" },
                        },
                    ],
                },
            } satisfies BucketArgs,
            { replicationConfiguration: [role] },
        ),
        resource(
            "aws:s3/bucketV2:BucketV2",
            "s3v2-rep",
            {
                replicationConfigurations: [
                    {
                        role: role.props.arn,
                        rules: [
                            {
                                status: "Enabled",
                                destinations: [{ bucket: "arn:aws:s3:::sandbox-replica" }],
                            },
                        ],
                    },
                ],
            } satisfies BucketV2Args,
            { replicationConfigurations: [role] },
        ),
        resource(
            "aws-native:s3:Bucket",
            "native-s3-rep",
            {
                replicationConfiguration: {
                    role: role.props.arn,
                    rules: [
                        {
                            status: "Enabled",
                            destination: { bucket: "arn:aws:s3:::sandbox-replica" },
                        },
                    ],
                },
                metadataConfiguration: { annotationTableConfiguration: { role: role.props.arn } },
            } satisfies NativeS3BucketProps,
            { replicationConfiguration: [role], metadataConfiguration: [role] },
        ),
        resource(
            "aws:sns/topic:Topic",
            "sns-topic",
            {
                applicationFailureFeedbackRoleArn: role.props.arn,
                applicationSuccessFeedbackRoleArn: role.props.arn,
                firehoseFailureFeedbackRoleArn: role.props.arn,
                firehoseSuccessFeedbackRoleArn: role.props.arn,
                httpFailureFeedbackRoleArn: role.props.arn,
                httpSuccessFeedbackRoleArn: role.props.arn,
                lambdaFailureFeedbackRoleArn: role.props.arn,
                lambdaSuccessFeedbackRoleArn: role.props.arn,
                sqsFailureFeedbackRoleArn: role.props.arn,
                sqsSuccessFeedbackRoleArn: role.props.arn,
            } satisfies TopicArgs,
            {
                applicationFailureFeedbackRoleArn: [role],
                applicationSuccessFeedbackRoleArn: [role],
                firehoseFailureFeedbackRoleArn: [role],
                firehoseSuccessFeedbackRoleArn: [role],
                httpFailureFeedbackRoleArn: [role],
                httpSuccessFeedbackRoleArn: [role],
                lambdaFailureFeedbackRoleArn: [role],
                lambdaSuccessFeedbackRoleArn: [role],
                sqsFailureFeedbackRoleArn: [role],
                sqsSuccessFeedbackRoleArn: [role],
            },
        ),
        resource(
            "aws-native:sns:Topic",
            "native-sns-topic",
            {
                deliveryStatusLogging: [
                    {
                        protocol: "lambda",
                        failureFeedbackRoleArn: role.props.arn,
                        successFeedbackRoleArn: role.props.arn,
                    },
                ],
            } satisfies NativeSnsTopicProps,
            { deliveryStatusLogging: [role] },
        ),
        resource(
            "aws:sns/topicSubscription:TopicSubscription",
            "sns-sub",
            {
                topic: "arn:aws:sns:us-east-2:123456789012:sandbox-topic",
                protocol: "firehose",
                endpoint: "arn:aws:firehose:us-east-2:123456789012:deliverystream/sandbox",
                subscriptionRoleArn: role.props.arn,
            } satisfies TopicSubscriptionArgs,
            { subscriptionRoleArn: [role] },
        ),
        resource(
            "aws-native:sns:Subscription",
            "native-sns-sub",
            {
                topicArn: "arn:aws:sns:us-east-2:123456789012:sandbox-topic",
                protocol: "firehose",
                endpoint: "arn:aws:firehose:us-east-2:123456789012:deliverystream/sandbox",
                subscriptionRoleArn: role.props.arn,
            } satisfies NativeSnsSubscriptionProps,
            { subscriptionRoleArn: [role] },
        ),
    ];
    assert.deepEqual(await violations([role, profile, ...valid]), []);

    const invalid = [
        resource("aws:cloudwatch/eventRule:EventRule", "ev-rule-bad", { roleArn: "arn:aws:iam::123456789012:role/x" }),
        resource("aws-native:events:Rule", "native-rule-bad", {
            targets: [{ roleArn: "arn:aws:iam::123456789012:role/x" }],
        }),
        resource("aws:ec2/spotFleetRequest:SpotFleetRequest", "sfr-bad", {
            iamFleetRole: "arn:aws:iam::123456789012:role/x",
        }),
        resource("aws-native:ec2:SpotFleet", "native-sfr-bad", {
            spotFleetRequestConfigData: { iamFleetRole: "arn:aws:iam::123456789012:role/x" },
        }),
        resource("aws:ecs/capacityProvider:CapacityProvider", "ecs-cp-bad", {
            managedInstancesProvider: { infrastructureRoleArn: "arn:aws:iam::123456789012:role/x" },
        }),
        resource("aws:ecs/service:Service", "ecs-nested-bad", {
            volumeConfiguration: { managedEbsVolume: { roleArn: "arn:aws:iam::123456789012:role/x" } },
        }),
        resource("aws:s3/bucket:Bucket", "s3-rep-bad", {
            replicationConfiguration: { role: "arn:aws:iam::123456789012:role/x" },
        }),
        resource("aws:sns/topic:Topic", "sns-topic-bad", {
            lambdaSuccessFeedbackRoleArn: "arn:aws:iam::123456789012:role/x",
        }),
        resource("aws-native:sns:Topic", "native-sns-topic-bad", {
            deliveryStatusLogging: [{ protocol: "lambda", failureFeedbackRoleArn: "arn:aws:iam::123456789012:role/x" }],
        }),
        resource("aws:sns/topicSubscription:TopicSubscription", "sns-sub-bad", {
            subscriptionRoleArn: "arn:aws:iam::123456789012:role/x",
        }),
        resource("aws-native:sns:Subscription", "native-sns-sub-bad", {
            subscriptionRoleArn: "arn:aws:iam::123456789012:role/x",
        }),
    ];
    assert.equal((await violations(invalid)).length, invalid.length);
});
