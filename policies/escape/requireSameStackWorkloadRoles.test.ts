import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { PolicyResource, StackValidationArgs } from "@pulumi/policy";

import { requireSameStackWorkloadRoles } from "./requireSameStackWorkloadRoles";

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
            name: "sandbox-fleet",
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
            { launchTemplateData: { iamInstanceProfile: { name: profile.props.name } } },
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
});
