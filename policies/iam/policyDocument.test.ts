import { strict as assert } from "node:assert";
import { test } from "node:test";

import { normalizePolicyDocument, PolicyDocumentError } from "./policyDocument";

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
    ];
    for (const document of documents) {
        assert.throws(() => normalizePolicyDocument(document), PolicyDocumentError);
    }
});
