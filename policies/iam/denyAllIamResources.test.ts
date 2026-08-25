import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { denyAllIamResources } from "./denyAllIamResources";

/**
 * Runs `IAM-001` for one resource type and returns its messages.
 */
async function violations(type: string): Promise<string[]> {
    const validate = denyAllIamResources.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("IAM-001 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate({ type, name: "test", props: {}, urn: `urn:test::${type}` } as ResourceValidationArgs, (message) =>
        result.push(message),
    );
    return result;
}

void test("IAM-001 blocks IAM resources from both AWS providers", async () => {
    assert.equal((await violations("aws:iam/role:Role")).length, 1);
    assert.equal((await violations("aws-native:iam:Role")).length, 1);
});

void test("IAM-001 permits non-IAM resources", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket"), []);
});
