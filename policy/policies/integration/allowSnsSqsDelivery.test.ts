import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { QueueArgs, QueuePolicyArgs } from "@pulumi/aws/sqs";

import { configuredValidationArgs } from "../testing/resourceValidation";
import { allowSnsSqsDelivery } from "./allowSnsSqsDelivery";

/**
 * Trusted integration scope used by SNS-to-SQS tests.
 */
const config = { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" };

/**
 * IAM condition forms used by these fixtures. Empty conditions are structurally
 * valid input but must be rejected by the bounded-delivery policy.
 */
interface SnsPolicyConditions {
    /**
     * Exact source topic ARN, when configured.
     */
    ArnEquals?: { "aws:SourceArn": string };
    /**
     * Exact source account, when configured.
     */
    StringEquals?: { "aws:SourceAccount": string };
}

/**
 * Single-statement IAM form used to test bounded and unbounded SNS grants.
 * This is a fixture subset, not a parser contract for all IAM documents.
 */
interface SnsPolicyStatement {
    /**
     * These fixtures exercise Allow grants only.
     */
    Effect: "Allow";
    /**
     * An exact service or the public principal used by negative tests.
     */
    Principal: { Service: string } | "*";
    /**
     * Exact or wildcard action used by the test.
     */
    Action: string;
    /**
     * Queue ARN or wildcard resource used by the test.
     */
    Resource: string;
    /**
     * Source restrictions, including empty restrictions for negative tests.
     */
    Condition: SnsPolicyConditions;
}

/**
 * Typed object-form policy document shared by JSON and AWS Native test inputs.
 */
interface SnsPolicyDocument {
    /**
     * One complete fixture statement.
     */
    Statement: SnsPolicyStatement;
}

/**
 * Optional replacements for a complete default statement. These overrides may
 * describe unsafe grants, but cannot introduce unknown keys or malformed types.
 */
type SnsPolicyOverrides = Partial<Pick<SnsPolicyStatement, "Principal" | "Action" | "Resource" | "Condition">>;

/**
 * Creates a complete policy document, with bounded defaults and typed overrides.
 * Malformed documents must instead enter through the raw test input helper.
 */
function policy(overrides: SnsPolicyOverrides = {}): SnsPolicyDocument {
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
    await validate(configuredValidationArgs({ type, props }, config), (message: string) => result.push(message));
    return result;
}

void test("INTEGRATION-003 permits bounded SNS policies in each provider form", async () => {
    assert.deepEqual(
        await violations("aws:sqs/queue:Queue", {
            name: "sandbox-queue",
            policy: JSON.stringify(policy()),
        } satisfies QueueArgs),
        [],
    );
    assert.deepEqual(
        await violations("aws:sqs/queuePolicy:QueuePolicy", {
            queueUrl: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
            policy: JSON.stringify(policy()),
        } satisfies QueuePolicyArgs),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:sqs:QueueInlinePolicy", {
            queue: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
            policyDocument: policy(),
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws:sqs/queuePolicy:QueuePolicy", {
            queueUrl: "https://sqs.us-west-2.amazonaws.com/123456789012/sandbox-queue",
            policy: JSON.stringify(
                policy({
                    Resource: "arn:aws:sqs:us-west-2:123456789012:sandbox-queue",
                    Condition: {
                        ArnEquals: { "aws:SourceArn": "arn:aws:sns:us-west-2:123456789012:sandbox-topic" },
                        StringEquals: { "aws:SourceAccount": config.sandboxAccountId },
                    },
                }),
            ),
        } satisfies QueuePolicyArgs),
        [],
    );
    assert.deepEqual(
        await violations("aws:sqs/queuePolicy:QueuePolicy", {
            queueUrl: "https://sqs.us-east-1.amazonaws.com/123456789012/sandbox-",
            policy: JSON.stringify(
                policy({
                    Resource: "arn:aws:sqs:us-east-1:123456789012:sandbox-",
                    Condition: {
                        ArnEquals: { "aws:SourceArn": "arn:aws:sns:us-east-1:123456789012:sandbox-" },
                        StringEquals: { "aws:SourceAccount": config.sandboxAccountId },
                    },
                }),
            ),
        } satisfies QueuePolicyArgs),
        [],
    );
});

void test("INTEGRATION-003 rejects unsupported grants and targets", async () => {
    /**
     * Creates one AWS SQS queue with an inline policy for negative tests.
     */
    const queue = (document: SnsPolicyDocument, name = "sandbox-queue"): Pick<QueueArgs, "name" | "policy"> => ({
        name,
        policy: JSON.stringify(document),
    });
    const cases = [
        queue(policy({ Principal: "*" })),
        queue(policy({ Action: "sqs:*" })),
        queue(policy({ Resource: "*" })),
        queue(policy({ Resource: "arn:aws:sqs:us-east-2:123456789012:sandbox-*" })),
        queue(policy({ Resource: "arn:aws:sqs:eu-west-1:123456789012:sandbox-queue" })),
        queue(
            policy({
                Condition: {
                    ArnEquals: { "aws:SourceArn": "arn:aws:sns:us-east-2:123456789012:sandbox-*" },
                    StringEquals: { "aws:SourceAccount": config.sandboxAccountId },
                },
            }),
        ),
        queue(
            policy({
                Condition: {
                    ArnEquals: { "aws:SourceArn": "arn:aws:sns:eu-west-1:123456789012:sandbox-topic" },
                    StringEquals: { "aws:SourceAccount": config.sandboxAccountId },
                },
            }),
        ),
        queue(policy({ Condition: {} })),
        queue(policy(), "protected-queue"),
    ];
    for (const props of cases) {
        assert.deepEqual(await violations("aws:sqs/queue:Queue", props), [
            "INTEGRATION-003: Resource type 'aws:sqs/queue:Queue' must grant only bounded sns.amazonaws.com SQS delivery.",
        ]);
    }
});

void test("INTEGRATION-003 rejects missing actions and empty or multiple principal entries", async () => {
    const statements = [
        { ...policy().Statement, Action: undefined },
        { ...policy().Statement, Action: [] },
        { ...policy().Statement, Principal: {} },
        { ...policy().Statement, Principal: { Service: [] } },
        { ...policy().Statement, Principal: { Service: "sns.amazonaws.com", AWS: "*" } },
    ];
    for (const Statement of statements) {
        assert.deepEqual(
            await violations("aws-native:sqs:QueueInlinePolicy", {
                queue: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
                policyDocument: { Statement },
            }),
            [
                "INTEGRATION-003: Resource type 'aws-native:sqs:QueueInlinePolicy' must grant only bounded sns.amazonaws.com SQS delivery.",
            ],
        );
    }
});

void test("INTEGRATION-003 rejects malformed policies through the raw input boundary", async () => {
    const documents = [
        "not-json",
        {},
        { Statement: null },
        { Statement: { ...policy().Statement, Action: 42 } },
        { Statement: { ...policy().Statement, Condition: { ArnEquals: "invalid" } } },
    ];
    for (const document of documents) {
        assert.deepEqual(
            await violations("aws:sqs/queuePolicy:QueuePolicy", {
                queueUrl: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
                policy: document,
            }),
            ["INTEGRATION-003: Resource type 'aws:sqs/queuePolicy:QueuePolicy' has a malformed SQS resource policy."],
        );
    }
});

void test("INTEGRATION-003 permits queues without a policy and ignores other resources", async () => {
    assert.deepEqual(await violations("aws:sqs/queue:Queue", { name: "sandbox-queue" }), []);
    assert.deepEqual(await violations("aws:sns/topic:Topic", {}), []);
});

void test("INTEGRATION-003 propagates an unknown nested source condition", async () => {
    const unknown = new Error("unknown source ARN");
    const sourceArn = Object.defineProperty({}, "aws:SourceArn", {
        enumerable: true,
        get: () => {
            throw unknown;
        },
    });
    await assert.rejects(
        violations("aws-native:sqs:QueueInlinePolicy", {
            queue: "https://sqs.us-east-2.amazonaws.com/123456789012/sandbox-queue",
            policyDocument: {
                Statement: { ...policy().Statement, Condition: { ArnEquals: sourceArn } },
            },
        }),
        (error: unknown) => error === unknown,
    );
});
