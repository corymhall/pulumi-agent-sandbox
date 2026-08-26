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
