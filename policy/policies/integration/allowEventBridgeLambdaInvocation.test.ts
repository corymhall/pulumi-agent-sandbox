import { strict as assert } from "node:assert";
import { test } from "node:test";

import { configuredValidationArgs } from "../testing/resourceValidation";
import { allowEventBridgeLambdaInvocation } from "./allowEventBridgeLambdaInvocation";

/**
 * Trusted integration scope used by EventBridge-to-Lambda tests.
 */
const config = { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" };

/**
 * Runs `INTEGRATION-002` and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = allowEventBridgeLambdaInvocation.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("INTEGRATION-002 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(configuredValidationArgs({ type, props }, config), (message: string) => result.push(message));
    return result;
}

void test("INTEGRATION-002 permits bounded EventBridge Lambda permissions for both providers", async () => {
    const common = {
        action: "lambda:InvokeFunction",
        principal: "events.amazonaws.com",
        sourceAccount: config.sandboxAccountId,
        sourceArn: "arn:aws:events:us-east-2:123456789012:rule/sandbox-rule",
    };
    assert.deepEqual(
        await violations("aws:lambda/permission:Permission", { ...common, function: "sandbox-function" }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:lambda:Permission", { ...common, functionName: "sandbox-function" }),
        [],
    );
    assert.deepEqual(
        await violations("aws:lambda/permission:Permission", {
            ...common,
            function: "sandbox-function",
            sourceArn: "arn:aws:events:us-west-2:123456789012:rule/sandbox-rule",
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws:lambda/permission:Permission", {
            ...common,
            function: "sandbox-function:prod",
            sourceArn: "arn:aws:events:us-east-1:123456789012:rule/sandbox-",
        }),
        [],
    );
});

void test("INTEGRATION-002 rejects unbounded EventBridge Lambda permission fields", async () => {
    const base = {
        action: "lambda:InvokeFunction",
        function: "sandbox-function",
        principal: "events.amazonaws.com",
        sourceAccount: config.sandboxAccountId,
        sourceArn: "arn:aws:events:us-east-2:123456789012:rule/sandbox-rule",
    };
    for (const props of [
        { ...base, action: "lambda:*" },
        { ...base, function: "protected-function" },
        { ...base, sourceAccount: "999999999999" },
        { ...base, sourceArn: "arn:aws:events:us-east-2:999999999999:rule/sandbox-rule" },
        { ...base, sourceArn: "arn:aws:events:eu-west-1:123456789012:rule/sandbox-rule" },
        { ...base, sourceArn: "arn:aws:events:us-east-2:123456789012:rule/sandbox-*" },
        { ...base, functionUrlAuthType: "NONE" },
    ]) {
        assert.equal((await violations("aws:lambda/permission:Permission", props)).length, 1);
    }
});

void test("INTEGRATION-002 ignores other principals and resources", async () => {
    assert.deepEqual(await violations("aws:lambda/permission:Permission", { principal: "s3.amazonaws.com" }), []);
    assert.deepEqual(await violations("aws:cloudwatch/eventRule:EventRule", {}), []);
});
