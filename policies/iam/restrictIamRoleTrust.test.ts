import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { restrictIamRoleTrust } from "./restrictIamRoleTrust";

/**
 * Trusted service principal allowlist used by role trust tests.
 */
const config = {
    allowedServicePrincipals: ["lambda.amazonaws.com", "events.amazonaws.com"],
};

/**
 * Runs `IAM-012` with trusted service principal test configuration.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = restrictIamRoleTrust.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("IAM-012 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(
        {
            type,
            name: "test",
            props,
            urn: `urn:test::${type}`,
            getConfig: () => config,
        } as ResourceValidationArgs,
        (message) => result.push(message),
    );
    return result;
}

void test("IAM-012 permits approved service trust in JSON and object forms", async () => {
    const statement = {
        Effect: "Allow",
        Principal: { Service: "lambda.amazonaws.com" },
        Action: "sts:AssumeRole",
    };
    assert.deepEqual(
        await violations("aws:iam/role:Role", { assumeRolePolicy: JSON.stringify({ Statement: [statement] }) }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:iam:Role", { assumeRolePolicyDocument: { Statement: statement } }),
        [],
    );
});

void test("IAM-012 denies public, AWS, federated, and unapproved service principals", async () => {
    const principals = [
        "*",
        { AWS: "arn:aws:iam::123456789012:root" },
        { Federated: "arn:aws:iam::123456789012:oidc-provider/example.com" },
        { Service: "unknown.amazonaws.com" },
    ];
    for (const principal of principals) {
        assert.ok(
            (
                await violations("aws:iam/role:Role", {
                    assumeRolePolicy: JSON.stringify({
                        Statement: { Effect: "Allow", Action: "sts:AssumeRole", Principal: principal },
                    }),
                })
            ).length > 0,
        );
    }
});

void test("IAM-012 denies unsupported trust actions and negated fields", async () => {
    assert.ok(
        (
            await violations("aws-native:iam:Role", {
                assumeRolePolicyDocument: {
                    Statement: {
                        Effect: "Allow",
                        Action: "sts:AssumeRoleWithWebIdentity",
                        Principal: { Service: "lambda.amazonaws.com" },
                    },
                },
            })
        ).length > 0,
    );
    assert.ok(
        (
            await violations("aws-native:iam:Role", {
                assumeRolePolicyDocument: {
                    Statement: { Effect: "Allow", Action: "sts:AssumeRole", NotPrincipal: { Service: "example" } },
                },
            })
        ).length > 0,
    );
});

void test("IAM-012 fails closed for missing and malformed trust policies", async () => {
    assert.equal((await violations("aws:iam/role:Role", {})).length, 1);
    assert.equal((await violations("aws:iam/role:Role", { assumeRolePolicy: "not-json" })).length, 1);
    assert.ok(
        (
            await violations("aws-native:iam:Role", {
                assumeRolePolicyDocument: { Statement: { Effect: "Allow", Action: "sts:AssumeRole" } },
            })
        ).length > 0,
    );
});

void test("IAM-012 ignores resources without role trust policies", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", {}), []);
});
