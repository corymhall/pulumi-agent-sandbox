import { strict as assert } from "node:assert";
import { test } from "node:test";

import { hasAllowPrincipal, normalizePolicyDocument, PolicyDocumentError } from "./policyDocument";

/**
 * Creates an enumerable property that throws the supplied preview error when read.
 */
function unknownProperty(key: string, error: Error): Record<string, unknown> {
    return Object.defineProperty({}, key, {
        enumerable: true,
        get: () => {
            throw error;
        },
    });
}

void test("Policy normalization preserves unknown errors at every document depth", () => {
    const unknown = new Error("unknown preview value");
    const unknownArray = Object.defineProperty([], "0", {
        get: () => {
            throw unknown;
        },
    });
    const documents = [
        unknownProperty("Statement", unknown),
        { Statement: unknownArray },
        ...["Effect", "Action", "Principal", "Resource", "Condition", "NotAction", "NotPrincipal", "NotResource"].map(
            (key) => ({ Statement: unknownProperty(key, unknown) }),
        ),
        { Statement: { Action: unknownArray } },
        { Statement: { Resource: unknownArray } },
        { Statement: { Principal: unknownProperty("Service", unknown) } },
        { Statement: { Principal: { Service: unknownArray } } },
        { Statement: { Condition: unknownProperty("ArnEquals", unknown) } },
        { Statement: { Condition: { ArnEquals: unknownProperty("aws:SourceArn", unknown) } } },
        { Statement: { Condition: { ArnEquals: { "aws:SourceArn": unknownArray } } } },
    ];
    for (const document of documents) {
        assert.throws(
            () => normalizePolicyDocument(document),
            (error: unknown) => error === unknown,
        );
    }
});

void test("Policy normalization still rejects malformed JSON and document structures", () => {
    const documents = [
        "not-json",
        "null",
        "[]",
        "{}",
        null,
        [],
        {},
        { Statement: null },
        { Statement: { Effect: 1 } },
        { Statement: { Action: [1] } },
        { Statement: { Principal: [] } },
        { Statement: { Condition: { ArnEquals: "invalid" } } },
        { Statement: {}, statement: {} },
        { Statement: { Effect: "Allow", Action: "sts:AssumeRole", action: "*" } },
        { Statement: { Effect: "Allow", Principal: { AWS: "*", aws: [] } } },
        { Statement: { Effect: "Allow", Condition: { ArnEquals: {}, arnequals: {} } } },
        { Statement: { Effect: "Allow", Condition: { ArnEquals: { "aws:SourceArn": "a", "aws:sourcearn": "b" } } } },
    ];
    for (const document of documents) {
        assert.throws(() => normalizePolicyDocument(document), PolicyDocumentError);
    }
});

void test("Policy normalization accepts boolean and numeric condition values", () => {
    const normalized = normalizePolicyDocument({
        Statement: {
            Effect: "Deny",
            Principal: "*",
            Action: "s3:*",
            Resource: "*",
            Condition: {
                Bool: { "aws:SecureTransport": false },
                NumericLessThanEquals: { "s3:max-keys": [10, 20] },
            },
        },
    });
    assert.deepEqual(normalized.statements[0]?.condition, {
        bool: { "aws:securetransport": ["false"] },
        numericlessthanequals: { "s3:max-keys": ["10", "20"] },
    });

    for (const invalidValue of [Number.NaN, Number.POSITIVE_INFINITY, [1, Number.NaN]]) {
        assert.throws(
            () =>
                normalizePolicyDocument({
                    Statement: {
                        Effect: "Allow",
                        Action: "s3:GetObject",
                        Resource: "*",
                        Condition: { NumericLessThanEquals: { "s3:max-keys": invalidValue } },
                    },
                }),
            PolicyDocumentError,
        );
    }
});

void test("hasAllowPrincipal detects both Principal and NotPrincipal in Allow statements", () => {
    const withNotPrincipal = normalizePolicyDocument({
        Statement: { Effect: "Allow", NotPrincipal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "*" },
    });
    assert.equal(hasAllowPrincipal(withNotPrincipal), true);

    const denyOnly = normalizePolicyDocument({
        Statement: { Effect: "Deny", NotPrincipal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "*" },
    });
    assert.equal(hasAllowPrincipal(denyOnly), false);
});
