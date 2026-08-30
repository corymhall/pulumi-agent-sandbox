import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { PolicyResource, StackValidationArgs } from "@pulumi/policy";

import { requireSameStackWorkloadRoles } from "./requireSameStackWorkloadRoles";

/**
 * Creates a minimal policy resource for stack-policy tests.
 */
function resource(
    type: string,
    name: string,
    props: Record<string, unknown>,
    propertyDependencies: Record<string, PolicyResource[]> = {},
): PolicyResource {
    return {
        type,
        name,
        props,
        urn: `urn:pulumi:dev::test::${type}::${name}`,
        propertyDependencies,
        dependencies: [],
    } as unknown as PolicyResource;
}

/**
 * Runs `ESCAPE-011` against test stack resources.
 */
async function violations(resources: PolicyResource[]): Promise<string[]> {
    const result: string[] = [];
    await requireSameStackWorkloadRoles.validateStack({ resources } as StackValidationArgs, (message: string) =>
        result.push(message),
    );
    return result;
}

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
