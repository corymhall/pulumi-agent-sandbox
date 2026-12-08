import { strict as assert } from "node:assert";
import { test } from "node:test";

import { isPropertyRecord } from "../readProperty";
import {
    configuredValidationArgs,
    PreviewUnknownError,
    resourceValidationArgs,
    unknownCheckingProxy,
    unknownPreviewValue,
    unwrapProxyTarget,
} from "./resourceValidation";

void test("resource validation fixtures supply SDK fields without reading raw properties", () => {
    const unknown = new Error("unknown preview value");
    const props = {
        /**
         * Throws only when the policy reads this security-critical property.
         */
        get role(): never {
            throw unknown;
        },
    };
    const args = resourceValidationArgs({ type: "aws:lambda/function:Function", name: "function", props });
    assert.equal(args.props, props);
    assert.equal(args.name, "function");
    assert.equal(args.urn, "urn:pulumi:dev::test::aws:lambda/function:Function::function");
    assert.deepEqual(args.opts, {
        protect: false,
        ignoreChanges: [],
        aliases: [],
        customTimeouts: { createSeconds: 0, updateSeconds: 0, deleteSeconds: 0 },
        additionalSecretOutputs: [],
    });
    assert.deepEqual(args.stackTags, new Map());
    assert.throws(
        () => args.props.role,
        (error: unknown) => error === unknown,
    );
    assert.throws(() => args.getConfig(), /does not implement this SDK operation/);
    assert.throws(() => args.notApplicable(), /does not implement this SDK operation/);
});

void test("configured validation fixtures preserve the supplied configuration contract", () => {
    const config = { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" };
    const provider = {
        type: "pulumi:providers:aws",
        name: "aws",
        urn: "urn:test:provider",
        props: { region: "us-east-2" },
    };
    const args = configuredValidationArgs({ type: "aws:sqs/queue:Queue", provider }, config);
    assert.equal(args.getConfig(), config);
    assert.equal(args.getConfig().sandboxAccountId, "123456789012");
    assert.equal(args.provider, provider);
    assert.deepEqual(args.props, {});
});

void test("unknownCheckingProxy throws lazily, allows writes without reading siblings, and unwraps", () => {
    const raw: Record<string, unknown> = {
        name: "sandbox-role",
        tags: unknownPreviewValue,
        nested: { items: ["known", unknownPreviewValue] },
    };
    const proxy = unknownCheckingProxy(raw);

    assert.equal(proxy.name, "sandbox-role");
    assert.throws(() => proxy.tags, PreviewUnknownError);

    proxy.permissionsBoundary = "arn:aws:iam::123456789012:policy/sandbox-boundary";
    const unwrapped = unwrapProxyTarget(proxy);
    assert.equal(unwrapped, raw);
    assert.equal(unwrapped.permissionsBoundary, "arn:aws:iam::123456789012:policy/sandbox-boundary");
    assert.equal(unwrapped.tags, unknownPreviewValue);

    const nested = proxy.nested;
    assert.ok(isPropertyRecord(nested));
    const items = nested.items;
    assert.ok(Array.isArray(items));
    assert.equal(items[0], "known");
    assert.throws(() => items[1], PreviewUnknownError);

    const editable = unknownCheckingProxy({ list: ["first"] });
    const list = editable.list;
    assert.ok(Array.isArray(list));
    assert.equal(list.push("second"), 2);
    assert.deepEqual(unwrapProxyTarget(editable).list, ["first", "second"]);
});
