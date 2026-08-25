import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import {
    prohibitedProviderAuthenticationProperties,
    requireEnvironmentAwsCredentials,
} from "./requireEnvironmentAwsCredentials";

/**
 * Runs `TARGET-003` with test provider inputs and returns its messages.
 */
async function getViolations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = requireEnvironmentAwsCredentials.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("TARGET-003 must define one resource validation function.");
    }

    const violations: string[] = [];
    await validate(
        {
            name: "test-provider",
            props,
            type,
            urn: `urn:pulumi:dev::test::${type}::test-provider`,
        } as ResourceValidationArgs,
        (message: string) => violations.push(message),
    );
    return violations;
}

void test("TARGET-003 permits AWS providers with no authentication properties", async () => {
    assert.deepEqual(
        await getViolations("pulumi:providers:aws", {
            allowedAccountIds: ["123456789012"],
            region: "us-east-2",
        }),
        [],
    );
});

void test("TARGET-003 blocks every AWS authentication property", async () => {
    for (const propertyName of prohibitedProviderAuthenticationProperties.aws) {
        const violations = await getViolations("pulumi:providers:aws", { [propertyName]: "configured" });
        assert.equal(violations.length, 1, propertyName);
        assert.match(violations[0], new RegExp(`'${propertyName}'`));
        assert.doesNotMatch(violations[0], /configured/);
    }
});

void test("TARGET-003 blocks every AWS Native authentication property", async () => {
    for (const propertyName of prohibitedProviderAuthenticationProperties["aws-native"]) {
        const violations = await getViolations("pulumi:providers:aws-native", {
            [propertyName]: "configured",
        });
        assert.equal(violations.length, 1, propertyName);
        assert.match(violations[0], new RegExp(`'${propertyName}'`));
        assert.doesNotMatch(violations[0], /configured/);
    }
});

void test("TARGET-003 reports each configured authentication path", async () => {
    const violations = await getViolations("pulumi:providers:aws", {
        accessKey: "secret-access-key",
        assumeRoles: [{ roleArn: "arn:aws:iam::123456789012:role/example" }],
        profile: "example",
    });

    assert.equal(violations.length, 3);
    assert.doesNotMatch(violations.join("\n"), /secret-access-key|123456789012|example/);
});

void test("TARGET-003 propagates an unknown authentication property to the Policy SDK", async () => {
    const props = Object.defineProperty({}, "accessKey", {
        enumerable: true,
        get: () => {
            throw new Error("unknown");
        },
    });

    await assert.rejects(getViolations("pulumi:providers:aws", props), /unknown/);
});

void test("TARGET-003 ignores ordinary resources and unrelated providers", async () => {
    assert.deepEqual(await getViolations("aws:s3/bucket:Bucket", { accessKey: "value" }), []);
    assert.deepEqual(await getViolations("pulumi:providers:awsx", { profile: "value" }), []);
});
