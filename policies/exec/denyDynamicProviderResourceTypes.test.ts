import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { denyDynamicProviderResourceTypes, dynamicProviderResourceTypes } from "./denyDynamicProviderResourceTypes";

/**
 * Runs `EXEC-001` for one resource type and returns its messages.
 */
async function getViolations(resourceType: string): Promise<string[]> {
    const validate = denyDynamicProviderResourceTypes.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("EXEC-001 must define one resource validation function.");
    }

    const violations: string[] = [];
    await validate({ type: resourceType } as ResourceValidationArgs, (message: string) => violations.push(message));
    return violations;
}

void test("EXEC-001 blocks each known dynamic-provider resource type", async () => {
    for (const resourceType of dynamicProviderResourceTypes) {
        assert.deepEqual(await getViolations(resourceType), [
            `EXEC-001: Dynamic-provider resource type '${resourceType}' is not permitted.`,
        ]);
    }
});

void test("EXEC-001 permits an ordinary managed resource type", async () => {
    assert.deepEqual(await getViolations("aws:s3/bucket:Bucket"), []);
});

void test("EXEC-001 does not classify an unknown dynamic package type", async () => {
    assert.deepEqual(await getViolations("example:dynamic:Resource"), []);
});
