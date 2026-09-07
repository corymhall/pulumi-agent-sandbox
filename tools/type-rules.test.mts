import { strict as assert } from "node:assert";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
    createSourceFile,
    forEachChild,
    getLeadingCommentRanges,
    getTrailingCommentRanges,
    ScriptTarget,
    type Node,
} from "typescript";

/**
 * Finds suppression directives in parsed comments, not in strings used by negative tests.
 * This check is independent of lint directives, which could suppress a lint rule itself.
 */
function suppressionComments(source: string): readonly string[] {
    const file = createSourceFile("source.ts", source, ScriptTarget.Latest, true);
    const violations = new Set<string>();
    /**
     * Visits comment trivia around each syntax node, including the end-of-file token.
     */
    function visit(node: Node): void {
        const comments = [
            ...(getLeadingCommentRanges(source, node.getFullStart()) ?? []),
            ...(getTrailingCommentRanges(source, node.end) ?? []),
        ];
        for (const comment of comments) {
            const text = source.slice(comment.pos, comment.end);
            if (/\b(?:eslint|oxlint)-(?:disable|enable)\b|@ts-(?:ignore|nocheck|expect-error)\b/u.test(text)) {
                violations.add(text);
            }
        }
        forEachChild(node, visit);
    }
    visit(file);
    return [...violations];
}

/**
 * Lists owned JavaScript and TypeScript sources. Dependency, build, Git, and vendored
 * trees are excluded; tests and tooling remain subject to the suppression check.
 */
function sourceFiles(directory: string): readonly string[] {
    const files: string[] = [];
    for (const entry of readdirSync(directory, { withFileTypes: true })) {
        const path = join(directory, entry.name);
        if (entry.isDirectory()) {
            if ([".git", "node_modules", "bin"].includes(entry.name) || path === resolve("tools/oxlint/anti-slop")) {
                continue;
            }
            files.push(...sourceFiles(path));
        } else if (entry.isFile() && /\.(?:[cm]?[jt]s|[jt]sx)$/u.test(entry.name)) {
            files.push(path);
        }
    }
    return files;
}

void test("suppression checks inspect comments without rejecting negative-test strings", () => {
    for (const directive of [
        "eslint-disable",
        "oxlint-disable-next-line",
        "@ts-ignore",
        "@ts-expect-error",
        "@ts-nocheck",
    ]) {
        assert.equal(suppressionComments(`/* ${directive} */\nexport const value = 1;`).length, 1);
        assert.equal(suppressionComments(`export const value = 1; // ${directive}`).length, 1);
        assert.equal(suppressionComments(`export const value = 1;\n// ${directive}`).length, 1);
        assert.deepEqual(suppressionComments(`export const fixture = "// ${directive}";`), []);
    }
});

void test("owned source and tests do not suppress checks with comments", () => {
    for (const path of sourceFiles(resolve("."))) {
        assert.deepEqual(suppressionComments(readFileSync(path, "utf8")), [], path);
    }
});

/**
 * Result of running the repository's real lint configuration on one isolated file.
 */
interface LintResult {
    /**
     * Process exit status; null means that the process did not exit normally.
     */
    readonly status: number | null;
    /**
     * Combined diagnostics, used to verify the specific rule that rejected the input.
     */
    readonly output: string;
}

/**
 * Runs both syntax and type-aware rules without changing or suppressing repository rules.
 * The temporary project contains only the probe, so existing migration errors cannot
 * make a negative case pass for an unrelated reason. Temporary files are always removed.
 */
function lintFixture(source: string): LintResult {
    const directory = mkdtempSync(join(tmpdir(), "pulumi-type-rules-"));
    try {
        const file = join(directory, "fixture.ts");
        const config = join(directory, "tsconfig.json");
        writeFileSync(file, source);
        writeFileSync(
            config,
            JSON.stringify({
                compilerOptions: {
                    strict: true,
                    noUncheckedIndexedAccess: true,
                    target: "ES2022",
                    module: "NodeNext",
                    types: [],
                },
                include: ["fixture.ts"],
            }),
        );
        const result = spawnSync(
            resolve("node_modules/.bin/oxlint"),
            ["-c", resolve(".oxlintrc.json"), "--type-aware", "--type-check", "--tsconfig", config, file],
            { encoding: "utf8", timeout: 30000 },
        );
        if (result.error) {
            throw result.error;
        }
        return { status: result.status, output: result.stdout + result.stderr };
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
}

/**
 * Requires a specific lint rejection instead of accepting any failed compiler run.
 */
function rejectsWith(source: string, diagnostic: string): void {
    const result = lintFixture(source);
    assert.equal(result.status, 1, result.output);
    assert.ok(result.output.includes(diagnostic), result.output);
}

void test("type rules reject a narrowing assertion despite its SAFETY comment", () => {
    rejectsWith(
        `
        interface Role { arn: string }
        export function role(value: Role | string): Role {
            // SAFETY: The provider supplied this value.
            return value as Role;
        }
    `,
        "typescript(no-unsafe-type-assertion)",
    );
});

void test("type rules permit object inputs for key and identity operations", () => {
    const result = lintFixture(`
        /**
         * Inspects property names without claiming that any field exists or has a value type.
         */
        export function hasStatement(value: object): boolean {
            return Object.keys(value).some((key) => key.toLowerCase() === "statement");
        }
        /**
         * Tests identity without reading resource fields.
         */
        export function wasSeen(value: object, seen: WeakSet<object>): boolean {
            return seen.has(value);
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules permit widening assertions without a safety marker", () => {
    const result = lintFixture(`
        /**
         * Decodes syntax without claiming a schema for the resulting value.
         */
        export function decodeJson(text: string): unknown {
            return JSON.parse(text) as unknown;
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules permit unknown inputs in parsers, validators, and error checks", () => {
    const result = lintFixture(`
        /**
         * Parses a string input without accepting other representations.
         */
        export function parseName(value: unknown): string {
            if (typeof value !== "string") {
                throw new TypeError("Expected a string.");
            }
            return value;
        }
        /**
         * Accepts only names in the sandbox scope; false may still describe a string.
         */
        export function isSandboxName(value: unknown): boolean {
            return typeof value === "string" && value.startsWith("sandbox-");
        }
        /**
         * Compares an arbitrary thrown value without assuming that it is an Error.
         */
        export function isExpectedError(cause: unknown, expected: Error): boolean {
            return cause === expected;
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules reject chained assertions in fixtures", () => {
    rejectsWith(
        `
        interface Role { arn: string }
        // SAFETY: This is test data.
        export const role = {} as unknown as Role;
    `,
        "anti-slop(no-chained-type-assertions)",
    );
});

void test("type rules reject explicit any, including dictionary values", () => {
    rejectsWith(`export const value: any = 1;`, "typescript(no-explicit-any)");
    rejectsWith(`export interface Properties { [key: string]: any }`, "typescript(no-explicit-any)");
});

void test("type rules permit unchecked returns from readers and JSON decoders", () => {
    const result = lintFixture(`
        /**
         * Reads a raw property without claiming that its value has been validated.
         */
        export function readProperty(props: Readonly<Record<string, unknown>>, key: string): unknown {
            return props[key];
        }
        /**
         * Decodes JSON syntax only; callers must validate the resulting structure.
         */
        export function decodeJson(text: string): unknown {
            const value: unknown = JSON.parse(text);
            return value;
        }
        /**
         * Reads a raw asynchronous result without selecting an unverified domain type.
         */
        export async function readAsync(source: () => Promise<unknown>): Promise<unknown> {
            return await source();
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules permit raw dictionaries in property validators", () => {
    const result = lintFixture(`
        /**
         * Accepts only an absent or explicitly disabled secret-generation input.
         * Other values are rejected without claiming a complete provider type.
         */
        export function permitsSecretFlag(props: Readonly<Record<string, unknown>>): boolean {
            const value = props.generateSecret;
            return value === undefined || value === false;
        }
        /**
         * Holds unchecked resource properties supplied by an external input source.
         */
        export interface RawProperties {
            [key: string]: unknown;
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules permit runtime checks in validators and validated unions", () => {
    const result = lintFixture(`
        /**
         * Requires a configured non-empty string without claiming a full resource type.
         */
        export function hasPublicKey(props: Readonly<Record<string, unknown>>): boolean {
            const value = props.publicKeyMaterial;
            return typeof value === "string" && value.length > 0;
        }
        /**
         * Accepts only one callable validator, not an absent callback or callback list.
         */
        export function runValidator(validate: (() => void) | (() => void)[] | undefined): void {
            if (typeof validate !== "function") {
                throw new TypeError("Expected one validator.");
            }
            validate();
        }
        /**
         * Selects the display name from either supported, already typed representation.
         */
        export function principalName(principal: string | { Service: string }): string {
            return typeof principal === "string" ? principal : principal.Service;
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules permit concrete string-keyed lookup tables", () => {
    const result = lintFixture(`
        /**
         * Maps supported resource types to the property that enables secret generation.
         */
        const properties: Readonly<Record<string, string>> = {
            "aws:cognito/userPoolClient:UserPoolClient": "generateSecret",
        };
        /**
         * Returns the configured property name, or undefined for an unsupported type.
         */
        export function propertyFor(resourceType: string): string | undefined {
            return properties[resourceType];
        }
    `);
    assert.equal(result.status, 0, result.output);
});

void test("type rules reject non-null assertions instead of absence checks", () => {
    rejectsWith(
        `export function first(values: string[]): string { return values[0]!; }`,
        "typescript(no-non-null-assertion)",
    );
});

void test("type rules reject TypeScript suppression comments", () => {
    for (const directive of ["ts-ignore", "ts-expect-error", "ts-nocheck"]) {
        rejectsWith(`// @${directive}\nexport const region: string = 42;`, "typescript(ban-ts-comment)");
    }
});

void test("type rules permit checked inputs, precise fixtures, and conditional omission", () => {
    const result = lintFixture(`
        export interface ResourceShape { arn: string }
        export interface Options { region?: string }
        export function isResource(value: unknown): value is ResourceShape {
            return typeof value === "object" && value !== null &&
                "arn" in value && typeof value.arn === "string";
        }
        export function options(region?: string): Options {
            return { ...(region === undefined ? {} : { region }) };
        }
        export const role = { arn: "arn:aws:iam::123456789012:role/sandbox-role" } satisfies ResourceShape;
    `);
    assert.equal(result.status, 0, result.output);
});
