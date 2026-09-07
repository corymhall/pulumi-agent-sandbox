import { strict as assert } from "node:assert";
import { test } from "node:test";

import { resourceValidationArgs } from "../testing/resourceValidation";
import { allowedResourcePackages, getResourcePackage, restrictResourcePackages } from "./restrictResourcePackages";

/**
 * Runs `EXEC-002` for one resource type and returns its messages.
 */
async function getViolations(resourceType: string): Promise<string[]> {
    const validate = restrictResourcePackages.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("EXEC-002 must define one resource validation function.");
    }

    const violations: string[] = [];
    await validate(resourceValidationArgs({ type: resourceType }), (message: string) => violations.push(message));
    return violations;
}

void test("EXEC-002 permits resources from each allowed package", async () => {
    assert.deepEqual(allowedResourcePackages, ["aws", "awsx", "aws-native"]);

    for (const resourceType of ["aws:s3/bucket:Bucket", "awsx:ec2:Vpc", "aws-native:s3:Bucket"]) {
        assert.deepEqual(await getViolations(resourceType), []);
    }
});

void test("EXEC-002 permits the Pulumi root stack", async () => {
    assert.deepEqual(await getViolations("pulumi:pulumi:Stack"), []);
});

void test("EXEC-002 permits provider resources for allowed packages", async () => {
    for (const packageName of allowedResourcePackages) {
        assert.equal(getResourcePackage(`pulumi:providers:${packageName}`), packageName);
        assert.deepEqual(await getViolations(`pulumi:providers:${packageName}`), []);
    }
});

void test("EXEC-002 blocks a resource from an unknown package", async () => {
    assert.deepEqual(await getViolations("random:index/randomString:RandomString"), [
        "EXEC-002: Resource package 'random' for type 'random:index/randomString:RandomString' is not permitted.",
    ]);
});

void test("EXEC-002 blocks a provider resource for an unknown package", async () => {
    assert.deepEqual(await getViolations("pulumi:providers:random"), [
        "EXEC-002: Resource package 'random' for type 'pulumi:providers:random' is not permitted.",
    ]);
});

void test("EXEC-002 fails closed for a malformed resource type", async () => {
    assert.deepEqual(await getViolations("invalid"), [
        "EXEC-002: Resource package 'unknown' for type 'invalid' is not permitted.",
    ]);
});
