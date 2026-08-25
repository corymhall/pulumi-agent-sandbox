import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { denyOrganizationAndAccountResources } from "./denyOrganizationAndAccountResources";

/**
 * Runs `IAM-019` for one resource type and returns its messages.
 */
async function violations(type: string): Promise<string[]> {
    const validate = denyOrganizationAndAccountResources.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("IAM-019 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate({ type, name: "test", props: {}, urn: `urn:test::${type}` } as ResourceValidationArgs, (message) =>
        result.push(message),
    );
    return result;
}

void test("IAM-019 blocks organization and account resources", async () => {
    for (const type of [
        "aws:organizations/account:Account",
        "aws:account/alternateContact:AlternateContact",
        "aws:iam/organizationsFeatures:OrganizationsFeatures",
        "aws-native:organizations:Policy",
        "aws-native:account:PrimaryContact",
    ]) {
        assert.equal((await violations(type)).length, 1, type);
    }
});

void test("IAM-019 permits ordinary resources", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket"), []);
});
