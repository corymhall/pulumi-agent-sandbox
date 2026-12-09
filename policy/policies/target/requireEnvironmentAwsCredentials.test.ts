import { strict as assert } from "node:assert";
import { test } from "node:test";

import { resourceValidationArgs } from "../testing/resourceValidation";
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
    await validate(resourceValidationArgs({ name: "test-provider", props, type }), (message: string) =>
        violations.push(message),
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
    const properties = prohibitedProviderAuthenticationProperties.aws;
    assert.ok(properties, "AWS authentication properties must be defined.");
    for (const propertyName of properties) {
        const violations = await getViolations("pulumi:providers:aws", { [propertyName]: "configured" });
        assert.equal(violations.length, 1, propertyName);
        assert.match(violations.join("\n"), new RegExp(`'${propertyName}'`));
        assert.doesNotMatch(violations.join("\n"), /configured/);
    }
});

void test("TARGET-003 blocks every AWS Native authentication property", async () => {
    const properties = prohibitedProviderAuthenticationProperties["aws-native"];
    assert.ok(properties, "AWS Native authentication properties must be defined.");
    for (const propertyName of properties) {
        const violations = await getViolations("pulumi:providers:aws-native", {
            [propertyName]: "configured",
        });
        assert.equal(violations.length, 1, propertyName);
        assert.match(violations.join("\n"), new RegExp(`'${propertyName}'`));
        assert.doesNotMatch(violations.join("\n"), /configured/);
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
