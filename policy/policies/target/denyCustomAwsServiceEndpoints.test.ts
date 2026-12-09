import { strict as assert } from "node:assert";
import { test } from "node:test";

import { resourceValidationArgs } from "../testing/resourceValidation";
import { denyCustomAwsServiceEndpoints } from "./denyCustomAwsServiceEndpoints";

/**
 * Runs `TARGET-004` with test provider inputs and returns its messages.
 */
async function getViolations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = denyCustomAwsServiceEndpoints.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("TARGET-004 must define one resource validation function.");
    }

    const violations: string[] = [];
    await validate(resourceValidationArgs({ name: "test-provider", props, type }), (message: string) =>
        violations.push(message),
    );
    return violations;
}

void test("TARGET-004 permits AWS providers with no custom endpoints", async () => {
    assert.deepEqual(
        await getViolations("pulumi:providers:aws", {
            allowedAccountIds: ["123456789012"],
            region: "us-east-2",
        }),
        [],
    );
    assert.deepEqual(await getViolations("pulumi:providers:aws", { insecure: false }), []);
    assert.deepEqual(await getViolations("pulumi:providers:aws-native", { region: "us-east-2", insecure: false }), []);
});

void test("TARGET-004 blocks custom endpoints for each AWS provider", async () => {
    for (const providerPackage of ["aws", "aws-native"]) {
        const violations = await getViolations(`pulumi:providers:${providerPackage}`, {
            endpoints: [{ sts: "http://localhost:4566" }],
        });

        assert.deepEqual(violations, [
            "TARGET-004: Provider 'test-provider' must not configure custom endpoint property 'endpoints'.",
        ]);
        assert.doesNotMatch(violations.join("\n"), /localhost|4566/);
    }
});

void test("TARGET-004 blocks proxy and TLS override properties on aws and aws-native providers", async () => {
    for (const [providerPackage, propertyName, value] of [
        ["aws", "httpProxy", "http://127.0.0.1:8080"],
        ["aws", "httpsProxy", "https://127.0.0.1:8443"],
        ["aws", "noProxy", "169.254.169.254"],
        ["aws", "customCaBundle", "/tmp/ca.pem"],
        ["aws", "insecure", true],
        ["aws", "insecure", "false"],
        ["aws-native", "insecure", true],
    ] as const) {
        const violations = await getViolations(`pulumi:providers:${providerPackage}`, { [propertyName]: value });
        assert.deepEqual(violations, [
            `TARGET-004: Provider 'test-provider' must not configure custom endpoint property '${propertyName}'.`,
        ]);
        assert.doesNotMatch(violations.join("\n"), /127\.0\.0\.1|8080|8443|ca\.pem|169\.254/);
    }
});

void test("TARGET-004 treats an explicitly configured empty endpoint list as prohibited", async () => {
    assert.equal((await getViolations("pulumi:providers:aws", { endpoints: [] })).length, 1);
});

void test("TARGET-004 propagates an unknown endpoint property to the Policy SDK", async () => {
    const props = Object.defineProperty({}, "endpoints", {
        enumerable: true,
        get: () => {
            throw new Error("unknown");
        },
    });

    await assert.rejects(getViolations("pulumi:providers:aws", props), /unknown/);
});

void test("TARGET-004 ignores ordinary resources and unrelated providers", async () => {
    const endpoints = [{ sts: "http://localhost:4566" }];
    assert.deepEqual(await getViolations("aws:s3/bucket:Bucket", { endpoints }), []);
    assert.deepEqual(await getViolations("pulumi:providers:awsx", { endpoints }), []);
});
