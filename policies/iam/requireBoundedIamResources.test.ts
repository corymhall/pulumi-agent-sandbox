import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { requireBoundedIamResources } from "./requireBoundedIamResources";

/**
 * Trusted bounded-IAM configuration used by policy tests.
 */
const config = {
    iamNamePrefix: "sandbox-",
    iamPathPrefix: "/sandbox/",
    permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/sandbox-boundary",
};

/**
 * Creates resource validation arguments with trusted bounded-IAM test configuration.
 */
function args(type: string, props: Record<string, unknown>): ResourceValidationArgs {
    return {
        type,
        name: "test",
        props,
        urn: `urn:test::${type}`,
        getConfig: () => config,
    } as ResourceValidationArgs;
}

/**
 * Runs `IAM-002` validation and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = requireBoundedIamResources.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("IAM-002 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(args(type, props), (message) => result.push(message));
    return result;
}

/**
 * Runs `IAM-002` remediation and returns changed resource properties.
 */
async function remediate(type: string, props: Record<string, unknown>): Promise<Record<string, unknown> | undefined> {
    const result = await requireBoundedIamResources.remediateResource!(args(type, props));
    return result as Record<string, unknown> | undefined;
}

void test("IAM-002 attaches and replaces the trusted permissions boundary", async () => {
    const original = {
        name: "sandbox-role",
        path: "/sandbox/roles/",
        description: "preserve me",
    };
    const remediated = await remediate("aws:iam/role:Role", original);
    assert.deepEqual(remediated, { ...original, permissionsBoundary: config.permissionsBoundaryArn });

    const replaced = await remediate("aws-native:iam:Role", {
        roleName: "sandbox-role",
        path: "/sandbox/roles/",
        permissionsBoundary: "arn:aws:iam::123456789012:policy/other",
    });
    assert.equal(replaced?.permissionsBoundary, config.permissionsBoundaryArn);
});

void test("IAM-002 leaves a correct boundary unchanged", async () => {
    assert.equal(
        await remediate("aws:iam/role:Role", {
            name: "sandbox-role",
            path: "/sandbox/",
            permissionsBoundary: config.permissionsBoundaryArn,
        }),
        undefined,
    );
});

void test("IAM-002 validates bounded roles from both AWS providers", async () => {
    assert.deepEqual(
        await violations("aws:iam/role:Role", {
            name: "sandbox-role",
            path: "/sandbox/roles/",
            permissionsBoundary: config.permissionsBoundaryArn,
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:iam:Role", {
            roleName: "sandbox-role",
            path: "/sandbox/roles/",
            permissionsBoundary: config.permissionsBoundaryArn,
        }),
        [],
    );
});

void test("IAM-002 rejects missing boundaries and identities outside the sandbox scope", async () => {
    assert.equal(
        (await violations("aws:iam/role:Role", { name: "outside-role", path: "/", permissionsBoundary: "other" }))
            .length,
        3,
    );
});

void test("IAM-002 permits attachments only to sandbox roles", async () => {
    assert.deepEqual(
        await violations("aws:iam/rolePolicyAttachment:RolePolicyAttachment", { role: "sandbox-role" }),
        [],
    );
    assert.equal(
        (await violations("aws:iam/rolePolicyAttachment:RolePolicyAttachment", { role: "protected-role" })).length,
        1,
    );
});

void test("IAM-002 denies unsupported IAM resource types and protected attachment targets", async () => {
    assert.equal((await violations("aws:iam/user:User", {})).length, 1);
    assert.equal((await violations("aws-native:iam:OidcProvider", {})).length, 1);
    assert.equal(
        (
            await violations("aws-native:iam:ManagedPolicy", {
                managedPolicyName: "sandbox-policy",
                path: "/sandbox/",
                users: ["protected-user"],
            })
        ).length,
        1,
    );
});

void test("IAM-002 ignores non-IAM resources", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", {}), []);
    assert.equal(await remediate("aws:s3/bucket:Bucket", {}), undefined);
});
