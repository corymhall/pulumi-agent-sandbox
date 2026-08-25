import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { allowS3LambdaInvocation } from "./allowS3LambdaInvocation";

/**
 * Trusted integration scope used by S3-to-Lambda tests.
 */
const config = { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" };

/**
 * Runs `INTEGRATION-001` and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = allowS3LambdaInvocation.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("INTEGRATION-001 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(
        { type, name: "test", props, urn: `urn:test::${type}`, getConfig: () => config } as ResourceValidationArgs,
        (message: string) => result.push(message),
    );
    return result;
}

void test("INTEGRATION-001 permits bounded S3 Lambda permissions for both providers", async () => {
    const common = {
        action: "lambda:InvokeFunction",
        principal: "s3.amazonaws.com",
        sourceAccount: config.sandboxAccountId,
        sourceArn: "arn:aws:s3:::sandbox-source",
    };
    assert.deepEqual(
        await violations("aws:lambda/permission:Permission", { ...common, function: "sandbox-function" }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:lambda:Permission", { ...common, functionName: "sandbox-function" }),
        [],
    );
});

void test("INTEGRATION-001 rejects unbounded S3 Lambda permission fields", async () => {
    const base = {
        action: "lambda:InvokeFunction",
        function: "sandbox-function",
        principal: "s3.amazonaws.com",
        sourceAccount: config.sandboxAccountId,
        sourceArn: "arn:aws:s3:::sandbox-source",
    };
    for (const props of [
        { ...base, action: "lambda:*" },
        { ...base, function: "protected-function" },
        { ...base, sourceAccount: "999999999999" },
        { ...base, sourceArn: "arn:aws:s3:::protected-source" },
        { ...base, principalOrgId: "o-example" },
    ]) {
        assert.equal((await violations("aws:lambda/permission:Permission", props)).length, 1);
    }
});

void test("INTEGRATION-001 ignores other principals and resources", async () => {
    assert.deepEqual(await violations("aws:lambda/permission:Permission", { principal: "events.amazonaws.com" }), []);
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", {}), []);
});
