import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { allowSnsSqsDelivery } from "./allowSnsSqsDelivery";

/**
 * Trusted integration scope used by SNS-to-SQS tests.
 */
const config = { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" };

/**
 * Creates one bounded SNS-to-SQS policy document.
 */
function policy(overrides: Record<string, unknown> = {}): Record<string, unknown> {
    return {
        Statement: {
            Effect: "Allow",
            Principal: { Service: "sns.amazonaws.com" },
            Action: "sqs:SendMessage",
            Resource: "arn:aws:sqs:us-east-2:123456789012:sandbox-queue",
            Condition: {
                ArnEquals: { "aws:SourceArn": "arn:aws:sns:us-east-2:123456789012:sandbox-topic" },
                StringEquals: { "aws:SourceAccount": config.sandboxAccountId },
            },
            ...overrides,
        },
    };
}

/**
 * Runs `INTEGRATION-003` and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = allowSnsSqsDelivery.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("INTEGRATION-003 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(
        { type, name: "test", props, urn: `urn:test::${type}`, getConfig: () => config } as ResourceValidationArgs,
        (message: string) => result.push(message),
    );
    return result;
}

void test("INTEGRATION-003 permits bounded SNS policies in each provider form", async () => {
    assert.deepEqual(
        await violations("aws:sqs/queue:Queue", { name: "sandbox-queue", policy: JSON.stringify(policy()) }),
        [],
    );
    assert.deepEqual(
        await violations("aws:sqs/queuePolicy:QueuePolicy", {
            queueUrl: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
            policy: JSON.stringify(policy()),
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:sqs:QueueInlinePolicy", {
            queue: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
            policyDocument: policy(),
        }),
        [],
    );
});

void test("INTEGRATION-003 rejects unsupported grants and targets", async () => {
    /**
     * Creates one AWS SQS queue with an inline policy for negative tests.
     */
    const queue = (document: Record<string, unknown>, name = "sandbox-queue") => ({ name, policy: document });
    const cases = [
        queue(policy({ Principal: "*" })),
        queue(policy({ Action: "sqs:*" })),
        queue(policy({ Resource: "*" })),
        queue(policy({ Condition: {} })),
        queue(policy(), "protected-queue"),
    ];
    for (const props of cases) {
        assert.equal((await violations("aws:sqs/queue:Queue", props)).length, 1);
    }
});

void test("INTEGRATION-003 rejects malformed policies", async () => {
    assert.equal(
        (
            await violations("aws:sqs/queuePolicy:QueuePolicy", {
                queueUrl: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
                policy: "not-json",
            })
        ).length,
        1,
    );
});

void test("INTEGRATION-003 permits queues without a policy and ignores other resources", async () => {
    assert.deepEqual(await violations("aws:sqs/queue:Queue", { name: "sandbox-queue" }), []);
    assert.deepEqual(await violations("aws:sns/topic:Topic", {}), []);
});
