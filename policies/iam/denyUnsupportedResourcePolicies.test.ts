import { strict as assert } from "node:assert";
import { test } from "node:test";

import { resourceValidationArgs, unknownCheckingProxy, unknownPreviewValue } from "../testing/resourceValidation";
import { denyUnsupportedResourcePolicies } from "./denyUnsupportedResourcePolicies";

/**
 * Runs `IAM-017` and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = denyUnsupportedResourcePolicies.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("IAM-017 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(resourceValidationArgs({ type, props }), (message) => result.push(message));
    return result;
}

void test("IAM-017 denies unsupported resource-policy principal grants", async () => {
    const policy = JSON.stringify({
        Statement: {
            Effect: "Allow",
            Principal: { AWS: "arn:aws:iam::123456789012:role/sandbox-reader" },
            Action: "s3:GetObject",
            Resource: "arn:aws:s3:::sandbox/*",
        },
    });
    const policyDocument: unknown = JSON.parse(policy);
    assert.equal((await violations("aws:s3/bucketPolicy:BucketPolicy", { policy })).length, 1);
    assert.equal(
        (
            await violations("aws-native:dynamodb:Table", {
                resourcePolicy: { policyDocument },
            })
        ).length,
        1,
    );
    assert.equal(
        (
            await violations("aws-native:ecr:Repository", {
                repositoryPolicyText: policyDocument,
            })
        ).length,
        1,
    );
    assert.equal(
        (
            await violations("aws-native:logs:LogGroup", {
                resourcePolicyDocument: policyDocument,
            })
        ).length,
        1,
    );
    assert.equal(
        (
            await violations("aws-native:dynamodb:Table", {
                streamSpecification: {
                    streamViewType: "NEW_IMAGE",
                    resourcePolicy: { policyDocument },
                },
            })
        ).length,
        1,
    );
    assert.equal((await violations("aws:opensearch/domain:Domain", { accessPolicies: policy })).length, 1);
    assert.equal(
        (
            await violations("aws:s3/bucketPolicy:BucketPolicy", {
                policy: JSON.stringify({
                    Statement: {
                        Effect: "Allow",
                        NotPrincipal: { AWS: "arn:aws:iam::123456789012:root" },
                        Action: "s3:GetObject",
                        Resource: "*",
                    },
                }),
            })
        ).length,
        1,
    );
});

void test("IAM-017 reads only policy properties so unknown siblings do not skip preview checks", async () => {
    const props = unknownCheckingProxy({
        bucket: unknownPreviewValue,
        policy: JSON.stringify({
            Statement: { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "*" },
        }),
    });
    assert.equal((await violations("aws:s3/bucketPolicy:BucketPolicy", props)).length, 1);
});

void test("IAM-017 denies SQS redrive permission policies", async () => {
    assert.equal(
        (
            await violations("aws:sqs/queue:Queue", {
                redriveAllowPolicy: JSON.stringify({ redrivePermission: "allowAll" }),
            })
        ).length,
        1,
    );
    assert.equal(
        (await violations("aws-native:sqs:Queue", { redriveAllowPolicy: { redrivePermission: "allowAll" } })).length,
        1,
    );
});

void test("IAM-017 denies unsupported Lambda permission principals", async () => {
    assert.equal(
        (
            await violations("aws:lambda/permission:Permission", {
                principal: "sns.amazonaws.com",
            })
        ).length,
        1,
    );
    assert.equal((await violations("aws-native:lambda:Permission", { principal: "*" })).length, 1);
});

void test("IAM-017 delegates supported integrations and KMS policy handling", async () => {
    assert.deepEqual(await violations("aws:lambda/permission:Permission", { principal: "s3.amazonaws.com" }), []);
    assert.deepEqual(await violations("aws-native:lambda:Permission", { principal: "events.amazonaws.com" }), []);
    assert.deepEqual(await violations("aws:sqs/queuePolicy:QueuePolicy", { policy: "not-json" }), []);
    assert.deepEqual(await violations("aws:kms/key:Key", { policy: "not-json" }), []);
});

void test("IAM-017 ignores identity policies without principals", async () => {
    assert.deepEqual(
        await violations("aws:transfer/user:User", {
            policy: JSON.stringify({ Statement: { Effect: "Allow", Action: "s3:GetObject", Resource: "*" } }),
        }),
        [],
    );
    assert.deepEqual(await violations("aws:iam/policy:Policy", { policy: JSON.stringify({ Statement: [] }) }), []);
});

void test("IAM-017 reports malformed unsupported policy properties", async () => {
    assert.equal((await violations("aws:s3/bucketPolicy:BucketPolicy", { policy: "not-json" })).length, 1);
});

void test("IAM-017 ignores ordinary properties and non-IAM lifecycle policies", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", { tags: { policy: "not a policy document" } }), []);
    assert.deepEqual(
        await violations("aws:ecr/lifecyclePolicy:LifecyclePolicy", {
            repository: "sandbox-repo",
            policy: JSON.stringify({ rules: [{ rulePriority: 1, action: { type: "expire" } }] }),
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:dynamodb:Table", {
            streamSpecification: { streamViewType: "NEW_IMAGE" },
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws:s3/bucketPolicy:BucketPolicy", {
            policy: JSON.stringify({
                Statement: {
                    Effect: "Deny",
                    Principal: "*",
                    Action: "s3:*",
                    Resource: "arn:aws:s3:::sandbox/*",
                    Condition: { Bool: { "aws:SecureTransport": false } },
                },
            }),
        }),
        [],
    );
});

void test("IAM-017 propagates an unknown nested resource ARN", async () => {
    const unknown = new Error("unknown resource ARN");
    const statement = Object.defineProperty(
        { Effect: "Allow", Principal: "*", Action: "dynamodb:GetItem" },
        "Resource",
        {
            enumerable: true,
            get: () => {
                throw unknown;
            },
        },
    );
    await assert.rejects(
        violations("aws-native:dynamodb:Table", { resourcePolicy: { policyDocument: { Statement: statement } } }),
        (error: unknown) => error === unknown,
    );
});
