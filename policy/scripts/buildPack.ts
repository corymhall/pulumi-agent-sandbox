import * as fs from "node:fs";
import { createRequire } from "node:module";
import * as path from "node:path";

import * as esbuild from "esbuild";
import * as ts from "typescript";

/**
 * RPC signature exports required from `@pulumi/pulumi/runtime/rpc` by `@pulumi/policy`.
 */
const RPC_SIGNATURES = ["specialSigKey", "specialAssetSig", "specialArchiveSig", "specialSecretSig"] as const;

/**
 * Set form of {@link RPC_SIGNATURES} for membership checks without type assertions.
 */
const RPC_SIGNATURE_SET: ReadonlySet<string> = new Set(RPC_SIGNATURES);

/**
 * Root `@pulumi/pulumi` members permitted in `@pulumi/policy` under the lean SDK redirect.
 */
const LEAN_ROOT_MEMBERS: ReadonlySet<string> = new Set(["asset", "Output"]);

/**
 * Members permitted on the redirected `Output` object.
 */
const LEAN_OUTPUT_MEMBERS: ReadonlySet<string> = new Set(["isInstance"]);

/**
 * Subpaths under `@pulumi/pulumi/` permitted inside the self-contained bundle.
 */
const ALLOWED_PULUMI_SUBPATH = /^(asset\/[^/]+\.js|utils\.js|proto\/[^/]+\.js)$/;

/**
 * Filenames in bundled npm packages included in `THIRD_PARTY_NOTICES.md`.
 */
const LICENSE_FILE = /^(licen[cs]e|notice|copying)([.-].*)?$/i;

/**
 * Metadata for the tiny local launcher package required by the Pulumi CLI.
 */
const LAUNCHER_PACKAGE_JSON = {
    name: "@pulumi/pulumi",
    version: "0.0.0-policy-pack-launcher",
    private: true,
    description:
        "Starts this self-contained policy pack. The Pulumi CLI runs @pulumi/pulumi/cmd/run-policy-pack from the pack's node_modules.",
};

/**
 * Entrypoint executed by the Pulumi CLI when launching a Node.js policy pack.
 */
const LAUNCHER_SOURCE = `"use strict";
const fail = (err) => {
    console.error((err && err.stack) || String(err));
    process.exitCode = 1;
};
process.on("uncaughtException", fail);
process.on("unhandledRejection", fail);
require(process.cwd());
`;

/**
 * Verified lean SDK facts collected before bundling `@pulumi/policy`.
 */
interface PolicySdkAssumptions {
    /**
     * Absolute path to `@pulumi/pulumi/asset`.
     */
    readonly assetPath: string;
    /**
     * Absolute path to `@pulumi/pulumi/utils`.
     */
    readonly utilsPath: string;
    /**
     * Virtual ESM source exporting the four RPC signature constants.
     */
    readonly rpcSource: string;
}

/**
 * Type guard checking whether an unknown value is a non-null, non-array object record.
 */
function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Reads and parses a JSON file, ensuring its top-level value is an object record.
 */
function readJsonRecord(filePath: string): Record<string, unknown> {
    const parsed: unknown = JSON.parse(fs.readFileSync(filePath, "utf8"));
    if (!isRecord(parsed)) {
        throw new Error(`Expected JSON object in ${filePath}`);
    }
    return parsed;
}

/**
 * Reads a required non-empty string property from a JSON object record.
 */
function readRequiredString(record: Record<string, unknown>, key: string, source: string): string {
    const value = record[key];
    if (typeof value !== "string" || value.length === 0) {
        throw new Error(`Expected non-empty string '${key}' in ${source}`);
    }
    return value;
}

/**
 * Visits every TypeScript AST node in pre-order while maintaining its ancestor chain.
 */
function walkTsNode(
    node: ts.Node,
    ancestors: ts.Node[],
    visit: (current: ts.Node, chain: readonly ts.Node[]) => void,
): void {
    visit(node, ancestors);
    ancestors.push(node);
    ts.forEachChild(node, (child) => {
        walkTsNode(child, ancestors, visit);
    });
    ancestors.pop();
}

/**
 * Extracts a static string from a string literal or substitution-free template literal AST node.
 */
function constantString(node: ts.Node | undefined): string | undefined {
    if (!node) {
        return undefined;
    }
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) {
        return node.text;
    }
    return undefined;
}

/**
 * Extracts the leading static prefix from a string literal, template literal, or `+` concatenation.
 */
function leadingString(node: ts.Node | undefined): string | undefined {
    if (!node) {
        return undefined;
    }
    if (ts.isBinaryExpression(node) && node.operatorToken.kind === ts.SyntaxKind.PlusToken) {
        return leadingString(node.left);
    }
    if (ts.isTemplateExpression(node)) {
        return node.head.text;
    }
    return constantString(node);
}

/**
 * Returns the matched `require(...)` call expression when `node` calls `require`, or `undefined` otherwise.
 */
function getRequireCall(node: ts.Node): ts.CallExpression | undefined {
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && node.expression.text === "require") {
        return node;
    }
    return undefined;
}

/**
 * Inspects one compiled `@pulumi/policy` JS file to ensure every `@pulumi/pulumi` access is covered by the lean redirect.
 */
function findLeanMemberProblems(sourceFile: ts.SourceFile, assetNames: ReadonlySet<string>): string[] {
    const bindings = new Map<string, string>();
    const problems: string[] = [];

    walkTsNode(sourceFile, [], (node, ancestors) => {
        const requireCall = getRequireCall(node);
        if (!requireCall) {
            return;
        }
        const source = constantString(requireCall.arguments[0]);
        if (source !== "@pulumi/pulumi" && source !== "@pulumi/pulumi/runtime/rpc") {
            return;
        }
        let holder = ancestors[ancestors.length - 1];
        if (holder && ts.isCallExpression(holder) && holder.arguments[0] === node) {
            holder = ancestors[ancestors.length - 2];
        }
        if (holder && ts.isVariableDeclaration(holder) && ts.isIdentifier(holder.name)) {
            bindings.set(holder.name.text, source);
        } else {
            problems.push(`require("${source}") is not assigned to a variable, so its uses cannot be checked`);
        }
    });

    walkTsNode(sourceFile, [], (node, ancestors) => {
        if (!ts.isIdentifier(node)) {
            return;
        }
        const source = bindings.get(node.text);
        if (!source) {
            return;
        }
        const parent = ancestors[ancestors.length - 1];
        if (parent && ts.isVariableDeclaration(parent) && parent.name === node) {
            return;
        }
        if (parent && ts.isPropertyAccessExpression(parent) && parent.name === node) {
            return;
        }

        const members: string[] = [];
        let child: ts.Node = node;
        for (let index = ancestors.length - 1; index >= 0 && members.length < 2; index -= 1) {
            const ancestor = ancestors[index];
            if (!ancestor || !ts.isPropertyAccessExpression(ancestor) || ancestor.expression !== child) {
                break;
            }
            members.push(ancestor.name.text);
            child = ancestor;
        }

        const accessText = [node.text, ...members].join(".");
        const first = members[0];
        if (source === "@pulumi/pulumi/runtime/rpc") {
            if (!first || !RPC_SIGNATURE_SET.has(first)) {
                problems.push(`${accessText} (${source})`);
            }
            return;
        }

        const second = members[1];
        const ok =
            first !== undefined &&
            LEAN_ROOT_MEMBERS.has(first) &&
            ((first === "asset" && second !== undefined && assetNames.has(second)) ||
                (first === "Output" && second !== undefined && LEAN_OUTPUT_MEMBERS.has(second)));
        if (!ok) {
            problems.push(`${accessText} (${source})`);
        }
    });

    return [...new Set(problems)];
}

/**
 * Verifies that `@pulumi/pulumi` and `@pulumi/policy` satisfy the invariants relied upon by the lean SDK redirect.
 */
function verifyPolicySdkAssumptions(packRequire: NodeJS.Require): PolicySdkAssumptions {
    const rpcPath = packRequire.resolve("@pulumi/pulumi/runtime/rpc.js");
    const rpcText = fs.readFileSync(rpcPath, "utf8");
    const rpcLines: string[] = [];
    const missingRpc: string[] = [];

    for (const signatureName of RPC_SIGNATURES) {
        const match = new RegExp(`exports\\.${signatureName} = "([0-9a-f]+)";`).exec(rpcText);
        if (match?.[1]) {
            rpcLines.push(`export const ${signatureName} = ${JSON.stringify(match[1])};`);
        } else {
            missingRpc.push(signatureName);
        }
    }
    if (missingRpc.length > 0) {
        throw new Error(`policy-lean: ${rpcPath} does not define ${missingRpc.join(", ")}`);
    }

    const utilsPath = packRequire.resolve("@pulumi/pulumi/utils");
    const utilsMod: unknown = packRequire(utilsPath);
    if (!isRecord(utilsMod) || typeof utilsMod["isInstance"] !== "function") {
        throw new Error(
            "policy-lean: @pulumi/pulumi/utils no longer exports isInstance, which the Output.isInstance redirect uses",
        );
    }

    const outputPath = packRequire.resolve("@pulumi/pulumi/output.js");
    const outputText = fs.readFileSync(outputPath, "utf8");
    if (!/isInstance\(\w+, "__pulumiOutput"\)/.test(outputText)) {
        throw new Error(
            `policy-lean: ${outputPath} no longer brands outputs with __pulumiOutput, which the Output.isInstance redirect checks`,
        );
    }

    const assetPath = packRequire.resolve("@pulumi/pulumi/asset");
    const assetMod: unknown = packRequire(assetPath);
    if (!isRecord(assetMod)) {
        throw new Error("policy-lean: @pulumi/pulumi/asset did not export an object");
    }
    const assetNames = new Set(Object.keys(assetMod).filter((name) => typeof assetMod[name] === "function"));

    const policyDir = path.dirname(packRequire.resolve("@pulumi/policy/package.json"));
    const policyJsFiles = fs
        .readdirSync(policyDir, { withFileTypes: true })
        .filter((entry) => entry.isFile() && entry.name.endsWith(".js"))
        .map((entry) => path.join(policyDir, entry.name))
        .sort();

    for (const filePath of policyJsFiles) {
        const sourceText = fs.readFileSync(filePath, "utf8");
        const sourceFile = ts.createSourceFile(filePath, sourceText, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
        const problems = findLeanMemberProblems(sourceFile, assetNames);
        if (problems.length > 0) {
            throw new Error(
                `policy-lean: @pulumi/policy/${path.basename(filePath)} reads values the @pulumi/pulumi redirect does not provide:\n${problems.join("\n")}`,
            );
        }
    }

    return {
        assetPath,
        utilsPath,
        rpcSource: `${rpcLines.join("\n")}\n`,
    };
}

/**
 * Creates the esbuild plugin redirecting `@pulumi/policy`'s `@pulumi/pulumi` imports to leaf modules.
 */
function createPolicyLeanPlugin(repoRoot: string, assumptions: PolicySdkAssumptions): esbuild.Plugin {
    const namespace = "policy-lean";
    const rootSource = [
        `import * as asset from ${JSON.stringify(assumptions.assetPath)};`,
        `import { isInstance } from ${JSON.stringify(assumptions.utilsPath)};`,
        "export { asset };",
        'export const Output = { isInstance: (o) => isInstance(o, "__pulumiOutput") };',
    ].join("\n");

    return {
        name: "policy-lean",
        setup(build) {
            build.onResolve({ filter: /^@pulumi\/pulumi(\/runtime\/rpc)?$/ }, (args) => {
                const normalizedImporter = args.importer.replaceAll("\\", "/");
                if (!normalizedImporter.includes("/node_modules/@pulumi/policy/")) {
                    return undefined;
                }
                if (args.path === "@pulumi/pulumi") {
                    return { path: "root", namespace };
                }
                if (args.path === "@pulumi/pulumi/runtime/rpc") {
                    return { path: "rpc", namespace };
                }
                return undefined;
            });

            build.onLoad({ filter: /^root$/, namespace }, () => ({
                contents: rootSource,
                loader: "js",
                resolveDir: repoRoot,
            }));

            build.onLoad({ filter: /^rpc$/, namespace }, () => ({
                contents: assumptions.rpcSource,
                loader: "js",
            }));
        },
    };
}

/**
 * Checks bundled module inputs and emitted code for disallowed `@pulumi/*` modules or surviving runtime requires.
 */
function verifyBundle(repoRoot: string, metafile: esbuild.Metafile, bundlePath: string): Map<string, string> {
    const bundledPackages = new Map<string, string>();
    const offenders = new Set<string>();

    for (const inputKey of Object.keys(metafile.inputs)) {
        const normalized = path.resolve(repoRoot, inputKey).replaceAll("\\", "/");
        const marker = "/node_modules/";
        const markerIndex = normalized.lastIndexOf(marker);
        if (markerIndex === -1) {
            continue;
        }
        const pkgPath = normalized.slice(markerIndex + marker.length);
        const parts = pkgPath.split("/");
        const first = parts[0];
        const second = parts[1];
        if (!first) {
            continue;
        }
        const pkg = first.startsWith("@") && second ? `${first}/${second}` : first;
        const pkgSegments = pkg.split("/").length;
        const rest = parts.slice(pkgSegments).join("/");
        const pkgRoot = normalized.slice(0, markerIndex + marker.length + pkg.length);

        if (pkg === "@pulumi/pulumi") {
            if (!ALLOWED_PULUMI_SUBPATH.test(rest)) {
                offenders.add(`${pkgPath} (only asset/, utils.js and proto/ of @pulumi/pulumi may be bundled)`);
            }
        } else if (pkg.startsWith("@pulumi/") && pkg !== "@pulumi/policy") {
            offenders.add(`${pkgPath} (unexpected @pulumi/* package bundled into self-contained pack)`);
        }

        bundledPackages.set(pkgRoot, pkg);
    }

    if (offenders.size > 0) {
        throw new Error(
            `bundle-guard: the bundle contains modules a self-contained pack must not inline:\n${[...offenders].sort().join("\n")}`,
        );
    }

    const bundleCode = fs.readFileSync(bundlePath, "utf8");
    const bundleAst = ts.createSourceFile(bundlePath, bundleCode, ts.ScriptTarget.Latest, false, ts.ScriptKind.JS);
    const survivingRequires = new Set<string>();

    walkTsNode(bundleAst, [], (node) => {
        let specifierNode: ts.Node | undefined;
        const requireCall = getRequireCall(node);
        if (requireCall) {
            specifierNode = requireCall.arguments[0];
        } else if (ts.isCallExpression(node) && node.expression.kind === ts.SyntaxKind.ImportKeyword) {
            specifierNode = node.arguments[0];
        }
        if (!specifierNode) {
            return;
        }
        const lead = leadingString(specifierNode);
        if (lead !== undefined && lead.startsWith("@pulumi/")) {
            survivingRequires.add(node.getText(bundleAst).slice(0, 80));
        }
    });

    if (survivingRequires.size > 0) {
        throw new Error(
            `bundle-guard: the bundle still requires @pulumi/* packages at runtime:\n${[...survivingRequires].sort().join("\n")}`,
        );
    }

    return bundledPackages;
}

/**
 * Generates `THIRD_PARTY_NOTICES.md` from all npm packages bundled into `dist/index.js`.
 */
function buildThirdPartyNotices(bundledPackages: ReadonlyMap<string, string>): string {
    const sectionsByKey = new Map<string, string>();

    for (const pkgRoot of bundledPackages.keys()) {
        const pkgJsonPath = path.join(pkgRoot, "package.json");
        const pkgJson = readJsonRecord(pkgJsonPath);
        const name = readRequiredString(pkgJson, "name", pkgJsonPath);
        const version = readRequiredString(pkgJson, "version", pkgJsonPath);

        const rawLicense = pkgJson["license"];
        let declaredLicense: string | undefined;
        if (typeof rawLicense === "string" && rawLicense.length > 0) {
            declaredLicense = rawLicense;
        } else if (isRecord(rawLicense) && typeof rawLicense["type"] === "string" && rawLicense["type"].length > 0) {
            declaredLicense = rawLicense["type"];
        }

        const licenseFiles = fs
            .readdirSync(pkgRoot, { withFileTypes: true })
            .filter((entry) => entry.isFile() && LICENSE_FILE.test(entry.name))
            .map((entry) => entry.name)
            .sort();

        const texts = licenseFiles.map(
            (fileName) => `\`\`\`text\n${fs.readFileSync(path.join(pkgRoot, fileName), "utf8").trim()}\n\`\`\``,
        );

        if (texts.length === 0) {
            if (!declaredLicense) {
                throw new Error(`stage-dist: ${name}@${version} ships no license file and declares no license`);
            }
            texts.push(`The package ships no license file; its package.json declares \`${declaredLicense}\`.`);
        }

        const key = `${name}@${version}`;
        sectionsByKey.set(
            key,
            `## ${name} ${version}\n\nLicense: ${declaredLicense ?? "see below"}\n\n${texts.join("\n\n")}\n`,
        );
    }

    const sortedKeys = [...sectionsByKey.keys()].sort((left, right) => left.localeCompare(right));
    const renderedSections = sortedKeys
        .map((key) => sectionsByKey.get(key))
        .filter((section): section is string => section !== undefined);

    return (
        "# Third-party notices\n\n" +
        "`index.js` bundles the open source packages below. Each keeps its own license, reproduced here.\n\n" +
        renderedSections.join("\n")
    );
}

/**
 * Writes the minimal `@pulumi/pulumi/cmd/run-policy-pack` launcher package to `targetDir`.
 */
function writeLauncher(targetDir: string): void {
    const cmdDir = path.join(targetDir, "cmd", "run-policy-pack");
    fs.mkdirSync(cmdDir, { recursive: true });
    fs.writeFileSync(path.join(targetDir, "package.json"), `${JSON.stringify(LAUNCHER_PACKAGE_JSON, null, 2)}\n`);
    fs.writeFileSync(path.join(cmdDir, "index.js"), LAUNCHER_SOURCE);
}

/**
 * Bundles the policy pack into a zero-runtime-dependency `dist/` directory and verifies its invariants.
 */
async function buildPack(): Promise<void> {
    const repoRoot = path.resolve(__dirname, "../../..");
    const distDir = path.join(repoRoot, "dist");
    const bundlePath = path.join(distDir, "index.js");

    const packRequire = createRequire(path.join(repoRoot, "package.json"));
    const assumptions = verifyPolicySdkAssumptions(packRequire);

    fs.rmSync(distDir, { recursive: true, force: true });
    fs.mkdirSync(distDir, { recursive: true });

    const buildResult = await esbuild.build({
        entryPoints: [path.join(repoRoot, "index.ts")],
        bundle: true,
        platform: "node",
        target: "node20",
        format: "cjs",
        outfile: bundlePath,
        metafile: true,
        minifyWhitespace: true,
        legalComments: "inline",
        plugins: [createPolicyLeanPlugin(repoRoot, assumptions)],
    });

    if (!buildResult.metafile) {
        throw new Error("buildPack: esbuild did not emit a metafile");
    }

    const bundledPackages = verifyBundle(repoRoot, buildResult.metafile, bundlePath);

    fs.copyFileSync(path.join(repoRoot, "PulumiPolicy.yaml"), path.join(distDir, "PulumiPolicy.yaml"));
    fs.writeFileSync(path.join(distDir, "THIRD_PARTY_NOTICES.md"), buildThirdPartyNotices(bundledPackages));

    const rootPkgPath = path.join(repoRoot, "package.json");
    const rootPkg = readJsonRecord(rootPkgPath);
    const distPkg = {
        name: readRequiredString(rootPkg, "name", rootPkgPath),
        version: readRequiredString(rootPkg, "version", rootPkgPath),
        main: "index.js",
        files: ["index.js", "PulumiPolicy.yaml", "THIRD_PARTY_NOTICES.md", "launcher"],
        dependencies: {
            "@pulumi/pulumi": "file:./launcher",
        },
    };
    fs.writeFileSync(path.join(distDir, "package.json"), `${JSON.stringify(distPkg, null, 2)}\n`);

    writeLauncher(path.join(distDir, "launcher"));
    writeLauncher(path.join(distDir, "node_modules", "@pulumi", "pulumi"));

    const sizeKb = Math.round(fs.statSync(bundlePath).size / 1024);
    const uniquePackageCount = new Set(bundledPackages.values()).size;
    console.log(`self-contained pack: dist/index.js ${sizeKb} KB, ${uniquePackageCount} bundled packages`);
}

void buildPack().catch((error: unknown) => {
    console.error(error instanceof Error ? (error.stack ?? error.message) : String(error));
    process.exitCode = 1;
});
