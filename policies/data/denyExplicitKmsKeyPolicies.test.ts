import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { denyExplicitKmsKeyPolicies } from "./denyExplicitKmsKeyPolicies";

/**
 * Runs `DATA-007` and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = denyExplicitKmsKeyPolicies.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("DATA-007 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(
        { type, name: "test", props, urn: `urn:test::${type}` } as ResourceValidationArgs,
        (message: string) => result.push(message),
    );
    return result;
}

void test("DATA-007 permits KMS keys that use default IAM delegation", async () => {
    assert.deepEqual(await violations("aws:kms/key:Key", {}), []);
    assert.deepEqual(await violations("aws-native:kms:Key", {}), []);
});

void test("DATA-007 denies explicit KMS key policies for both providers", async () => {
    const policy = { Statement: [] };
    assert.equal((await violations("aws:kms/key:Key", { policy: JSON.stringify(policy) })).length, 1);
    assert.equal((await violations("aws-native:kms:Key", { keyPolicy: policy })).length, 1);
});

void test("DATA-007 ignores non-KMS resources", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", { policy: "example" }), []);
});
