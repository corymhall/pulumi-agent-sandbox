import { strict as assert } from "node:assert";
import { test } from "node:test";

import { isPropertyRecord, readOptionalProperty } from "./readProperty";

void test("property record guards validate only the container, not its field values", () => {
    for (const value of [{}, { role: 42 }, { nested: { role: null } }]) {
        assert.equal(isPropertyRecord(value), true);
    }
    for (const value of [undefined, null, [], "role", 42, false]) {
        assert.equal(isPropertyRecord(value), false);
    }
    assert.equal(readOptionalProperty({}, "role"), undefined);
});

void test("property record guards do not eagerly read unknown values", () => {
    const unknown = new Error("unknown role");
    const props = {
        /**
         * Simulates a property that cannot be read until the update.
         */
        get role(): never {
            throw unknown;
        },
    };
    assert.equal(isPropertyRecord(props), true);
    assert.throws(
        () => readOptionalProperty(props, "role"),
        (error: unknown) => error === unknown,
    );
});
