import * as assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import test from "node:test";

import * as grpc from "@grpc/grpc-js";
import { AnalyzerClient } from "@pulumi/pulumi/proto/analyzer_grpc_pb";
import {
    AnalyzeRequest,
    type AnalyzeResponse,
    AnalyzeStackRequest,
    type AnalyzerInfo,
    AnalyzerProviderResource,
    AnalyzerResource,
    AnalyzerResourceOptions,
    ConfigureAnalyzerRequest,
    EnforcementLevel,
    PolicyConfig,
    type RemediateResponse,
} from "@pulumi/pulumi/proto/analyzer_pb";
import { specialArchiveSig, specialAssetSig, specialSecretSig, specialSigKey } from "@pulumi/pulumi/runtime/rpc";
import { Empty } from "google-protobuf/google/protobuf/empty_pb";
import { type JavaScriptValue, Struct } from "google-protobuf/google/protobuf/struct_pb";

import { policies } from "../policies";

/**
 * Maximum wait time for policy server startup and each gRPC call in the smoke test.
 */
const SMOKE_TIMEOUT_MS = 30_000;

/**
 * Running child-process handle for the launched policy pack server.
 */
interface PolicyServerProcess {
    /**
     * TCP port the gRPC analyzer server is listening on.
     */
    readonly port: string;
    /**
     * Terminates the child server process.
     */
    readonly stop: () => void;
}

/**
 * Starts the staged policy pack server using `@pulumi/pulumi/cmd/run-policy-pack` and resolves its listening port.
 */
function startPolicyServer(runnerPath: string, workingDir: string): Promise<PolicyServerProcess> {
    return new Promise((resolve, reject) => {
        const child = spawn(process.execPath, [runnerPath, "127.0.0.1:0", "."], {
            cwd: workingDir,
            stdio: ["ignore", "pipe", "pipe"],
        });

        let stdout = "";
        let stderr = "";
        let settled = false;

        const stop = (): void => {
            if (!child.killed) {
                child.kill();
            }
        };

        const finish = (error: Error | undefined, port: string | undefined): void => {
            if (settled) {
                return;
            }
            settled = true;
            clearTimeout(timer);
            if (error || port === undefined) {
                stop();
                reject(error ?? new Error("policy server failed without an error"));
                return;
            }
            resolve({
                port,
                stop,
            });
        };

        const failure = (reason: string): Error => new Error(`${reason}; stderr:\n${stderr.slice(0, 2000)}`);
        const timer = setTimeout(
            () => finish(failure(`no listening port within ${SMOKE_TIMEOUT_MS / 1000}s`), undefined),
            SMOKE_TIMEOUT_MS,
        );

        child.stdout.on("data", (chunk: Buffer | string) => {
            stdout += String(chunk);
            const port = stdout
                .split("\n")
                .map((line) => line.trim())
                .find((line) => /^\d+$/.test(line));
            if (port !== undefined) {
                finish(undefined, port);
            }
        });

        child.stderr.on("data", (chunk: Buffer | string) => {
            stderr += String(chunk);
        });
        child.on("error", (error) => finish(error, undefined));
        child.on("exit", (code, signal) => {
            finish(failure(`policy server exited early (code=${String(code)}, signal=${String(signal)})`), undefined);
        });
    });
}

/**
 * Invokes a unary gRPC method on `AnalyzerClient` with a bounded deadline.
 */
function callUnary<TRequest, TResponse>(
    invoke: (
        request: TRequest,
        metadata: grpc.Metadata,
        options: Partial<grpc.CallOptions>,
        callback: (error: grpc.ServiceError | null, response: TResponse) => void,
    ) => grpc.ClientUnaryCall,
    request: TRequest,
): Promise<TResponse> {
    return new Promise((resolve, reject) => {
        invoke(request, new grpc.Metadata(), { deadline: Date.now() + SMOKE_TIMEOUT_MS }, (error, response) => {
            if (error) {
                reject(error);
                return;
            }
            resolve(response);
        });
    });
}

/**
 * Builds an approved `us-east-2` AWS provider protobuf message for resource analysis calls.
 */
function createApprovedAwsProvider(): AnalyzerProviderResource {
    const provider = new AnalyzerProviderResource();
    provider.setType("pulumi:providers:aws");
    provider.setName("smoke-aws");
    provider.setUrn("urn:pulumi:smoke::smoke::pulumi:providers:aws::smoke-aws");
    provider.setProperties(Struct.fromJavaScript({ region: "us-east-2" }));
    return provider;
}

/**
 * Builds empty `AnalyzerResourceOptions` containing `CustomTimeouts` required by `@pulumi/policy`.
 */
function createResourceOptions(): AnalyzerResourceOptions {
    const options = new AnalyzerResourceOptions();
    options.setCustomtimeouts(new AnalyzerResourceOptions.CustomTimeouts());
    return options;
}

/**
 * Builds an `AnalyzeRequest` for one resource type, property record, and optional provider.
 */
function createAnalyzeRequest(
    type: string,
    name: string,
    properties: Record<string, JavaScriptValue>,
    provider?: AnalyzerProviderResource,
): AnalyzeRequest {
    const request = new AnalyzeRequest();
    request.setType(type);
    request.setName(name);
    request.setUrn(`urn:pulumi:smoke::smoke::${type}::${name}`);
    request.setProperties(Struct.fromJavaScript(properties));
    request.setOptions(createResourceOptions());
    if (provider) {
        request.setProvider(provider);
    }
    return request;
}

/**
 * Builds a `PolicyConfig` entry for `ConfigureAnalyzerRequest`.
 */
function createPolicyConfig(
    enforcementLevel: EnforcementLevel,
    properties: Record<string, JavaScriptValue>,
): PolicyConfig {
    const config = new PolicyConfig();
    config.setEnforcementlevel(enforcementLevel);
    config.setProperties(Struct.fromJavaScript(properties));
    return config;
}

/**
 * Builds a `ConfigureAnalyzerRequest` setting `callerExemption` across all policies alongside
 * required sandbox configuration for IAM and service integration rules.
 */
function createConfiguredRequest(callerExemption?: Record<string, JavaScriptValue>): ConfigureAnalyzerRequest {
    const configureReq = new ConfigureAnalyzerRequest();
    const configMap = configureReq.getPolicyconfigMap();

    const perPolicyProperties = new Map<string, Record<string, JavaScriptValue>>([
        [
            "iam-002-require-bounded-iam-resources",
            {
                permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/pulumi-agent-sandbox-workload-boundary-dev",
                iamPathPrefix: "/sandbox-agent/",
            },
        ],
        [
            "iam-012-restrict-role-trust",
            {
                allowedServicePrincipals: ["events.amazonaws.com", "lambda.amazonaws.com"],
            },
        ],
        [
            "integration-001-allow-s3-lambda-invocation",
            { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" },
        ],
        [
            "integration-002-allow-eventbridge-lambda-invocation",
            { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" },
        ],
        ["integration-003-allow-sns-sqs-delivery", { sandboxAccountId: "123456789012", sandboxNamePrefix: "sandbox-" }],
    ]);

    for (const policy of policies) {
        const enforcementLevel =
            policy.enforcementLevel === "remediate" ? EnforcementLevel.REMEDIATE : EnforcementLevel.MANDATORY;
        const baseProperties = perPolicyProperties.get(policy.name) ?? {};
        const properties: Record<string, JavaScriptValue> =
            callerExemption === undefined ? baseProperties : { ...baseProperties, callerExemption };
        if (Object.keys(properties).length > 0 || callerExemption !== undefined) {
            configMap.set(policy.name, createPolicyConfig(enforcementLevel, properties));
        }
    }

    return configureReq;
}

void test("self-contained dist pack installs offline and handles gRPC Analyzer RPCs", async () => {
    const repoRoot = path.resolve(__dirname, "../../..");
    const distDir = path.join(repoRoot, "dist");
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "policy-pack-smoke-"));

    let server: PolicyServerProcess | undefined;
    let client: AnalyzerClient | undefined;

    try {
        fs.cpSync(distDir, tmpDir, {
            recursive: true,
            filter: (sourcePath) => {
                const relative = path.relative(distDir, sourcePath);
                const topSegment = relative.split(path.sep)[0];
                return topSegment !== "node_modules";
            },
        });

        execFileSync("npm", ["install", "--offline", "--no-audit", "--no-fund", "--loglevel=error"], {
            cwd: tmpDir,
            stdio: ["ignore", "ignore", "pipe"],
        });

        const runnerPath = execFileSync(
            process.execPath,
            ["-e", "console.log(require.resolve('@pulumi/pulumi/cmd/run-policy-pack'))"],
            { cwd: tmpDir, encoding: "utf8" },
        ).trim();

        server = await startPolicyServer(runnerPath, tmpDir);
        client = new AnalyzerClient(`127.0.0.1:${server.port}`, grpc.credentials.createInsecure());
        const activeClient = client;

        // 1. GetAnalyzerInfo: verify pack name, exact exported policy set, and remediationSteps.
        const analyzerInfo = await callUnary<Empty, AnalyzerInfo>(
            (req, md, opts, cb) => activeClient.getAnalyzerInfo(req, md, opts, cb),
            new Empty(),
        );
        assert.equal(analyzerInfo.getName(), "pulumi-agent-sandbox");

        const expectedPolicyNames = policies.map((policy) => policy.name).sort();
        const actualPolicyInfos = analyzerInfo.getPoliciesList();
        const actualPolicyNames = actualPolicyInfos.map((info) => info.getName()).sort();
        assert.deepEqual(actualPolicyNames, expectedPolicyNames);

        for (const policyInfo of actualPolicyInfos) {
            assert.ok(
                policyInfo.getRemediationSteps().trim().length > 0,
                `Expected non-empty remediationSteps for policy '${policyInfo.getName()}'`,
            );
            const configSchema = policyInfo.getConfigschema();
            assert.ok(configSchema, `Expected configSchema for policy '${policyInfo.getName()}'`);
            const schemaProperties = configSchema.getProperties()?.toJavaScript();
            assert.ok(
                schemaProperties && "callerExemption" in schemaProperties,
                `Expected optional callerExemption property in configSchema for '${policyInfo.getName()}'`,
            );
            assert.equal(
                configSchema.getRequiredList().includes("callerExemption"),
                false,
                `Expected callerExemption not to be required for '${policyInfo.getName()}'`,
            );
        }

        // 2. Configure: apply trusted sandbox runner configuration.
        await callUnary<ConfigureAnalyzerRequest, Empty>(
            (req, md, opts, cb) => activeClient.configure(req, md, opts, cb),
            createConfiguredRequest(),
        );

        const approvedProvider = createApprovedAwsProvider();

        // 3. Analyze denied resource (EXEC-003).
        const deniedResponse = await callUnary<AnalyzeRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyze(req, md, opts, cb),
            createAnalyzeRequest("aws:cloudformation/stack:Stack", "bad-stack", {}, approvedProvider),
        );
        assert.ok(
            deniedResponse
                .getDiagnosticsList()
                .some(
                    (diagnostic) =>
                        diagnostic.getEnforcementlevel() === EnforcementLevel.MANDATORY &&
                        diagnostic.getMessage().includes("EXEC-003"),
                ),
            "Expected mandatory EXEC-003 diagnostic for aws:cloudformation/stack:Stack",
        );

        // 4. Analyze provider with prohibited authentication input (TARGET-003).
        const badProviderResponse = await callUnary<AnalyzeRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyze(req, md, opts, cb),
            createAnalyzeRequest("pulumi:providers:aws", "bad-provider", {
                region: "us-east-2",
                accessKey: "AKIAEXAMPLE",
            }),
        );
        assert.ok(
            badProviderResponse
                .getDiagnosticsList()
                .some((diagnostic) => diagnostic.getMessage().includes("TARGET-003")),
            "Expected TARGET-003 diagnostic for static provider credentials",
        );

        // 5. Analyze allowed resource + asset/archive/secret deserialization through the lean redirect.
        const allowedBucketResponse = await callUnary<AnalyzeRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyze(req, md, opts, cb),
            createAnalyzeRequest("aws:s3/bucket:Bucket", "smoke-bucket", { bucket: "sandbox-smoke" }, approvedProvider),
        );
        assert.equal(allowedBucketResponse.getDiagnosticsList().length, 0);

        const smokeAsset: Record<string, JavaScriptValue> = {
            [specialSigKey]: specialAssetSig,
            text: "smoke",
        };
        const smokeArchive: Record<string, JavaScriptValue> = {
            [specialSigKey]: specialArchiveSig,
            assets: { "smoke.txt": smokeAsset },
        };
        const smokeSecret: Record<string, JavaScriptValue> = {
            [specialSigKey]: specialSecretSig,
            value: "smoke",
        };
        const specialValuesResponse = await callUnary<AnalyzeRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyze(req, md, opts, cb),
            createAnalyzeRequest(
                "aws:s3/bucket:Bucket",
                "smoke-bucket-special",
                {
                    bucket: "sandbox-smoke",
                    smokeAsset,
                    smokeArchive,
                    smokeSecret,
                },
                approvedProvider,
            ),
        );
        assert.equal(specialValuesResponse.getDiagnosticsList().length, 0);

        const iamRoleRequest = createAnalyzeRequest(
            "aws:iam/role:Role",
            "smoke-role",
            {
                assumeRolePolicy: JSON.stringify({
                    Version: "2012-10-17",
                    Statement: [
                        {
                            Effect: "Allow",
                            Principal: { Service: "lambda.amazonaws.com" },
                            Action: "sts:AssumeRole",
                        },
                    ],
                }),
            },
            approvedProvider,
        );

        // 6. Remediate IAM role with IAM-002 boundary and path prefix.
        const remediateResponse = await callUnary<AnalyzeRequest, RemediateResponse>(
            (req, md, opts, cb) => activeClient.remediate(req, md, opts, cb),
            iamRoleRequest,
        );
        const iamRemediation = remediateResponse
            .getRemediationsList()
            .find((remediation) => remediation.getPolicyname() === "iam-002-require-bounded-iam-resources");
        assert.ok(iamRemediation, "Expected IAM-002 remediation on aws:iam/role:Role");
        const remediatedProps = iamRemediation.getProperties()?.toJavaScript();
        assert.equal(
            remediatedProps?.["permissionsBoundary"],
            "arn:aws:iam::123456789012:policy/pulumi-agent-sandbox-workload-boundary-dev",
        );
        assert.equal(remediatedProps?.["path"], "/sandbox-agent/");

        // 7. AnalyzeStack for ESCAPE-011 external role rejection.
        const lambdaUrn = "urn:pulumi:smoke::smoke::aws:lambda/function:Function::fn";
        const lambdaResource = new AnalyzerResource();
        lambdaResource.setType("aws:lambda/function:Function");
        lambdaResource.setName("fn");
        lambdaResource.setUrn(lambdaUrn);
        lambdaResource.setProperties(Struct.fromJavaScript({ role: "arn:aws:iam::123456789012:role/external" }));
        lambdaResource.setOptions(createResourceOptions());
        lambdaResource.setProvider(approvedProvider);

        const stackRequest = new AnalyzeStackRequest();
        stackRequest.setResourcesList([lambdaResource]);
        const stackResponse = await callUnary<AnalyzeStackRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyzeStack(req, md, opts, cb),
            stackRequest,
        );
        assert.ok(
            stackResponse
                .getDiagnosticsList()
                .some(
                    (diagnostic) => diagnostic.getUrn() === lambdaUrn && diagnostic.getMessage().includes("ESCAPE-011"),
                ),
            "Expected ESCAPE-011 diagnostic on Lambda function with external role",
        );

        // 8. Re-Configure with callerExemption: enforce for team or unallowlisted callers, bypass for allowlisted personal caller.
        const badStackRequest = createAnalyzeRequest(
            "aws:cloudformation/stack:Stack",
            "bad-stack",
            {},
            approvedProvider,
        );

        for (const nonExemptCaller of [
            {
                tokenType: "team",
                userLogin: "team-account:smoke",
                exemptPersonalUsers: ["example-admin"],
            },
            {
                tokenType: "personal",
                userLogin: "other-user",
                exemptPersonalUsers: ["example-admin"],
            },
        ]) {
            await callUnary<ConfigureAnalyzerRequest, Empty>(
                (req, md, opts, cb) => activeClient.configure(req, md, opts, cb),
                createConfiguredRequest(nonExemptCaller),
            );
            const nonExemptAnalyze = await callUnary<AnalyzeRequest, AnalyzeResponse>(
                (req, md, opts, cb) => activeClient.analyze(req, md, opts, cb),
                badStackRequest,
            );
            assert.ok(
                nonExemptAnalyze
                    .getDiagnosticsList()
                    .some((diagnostic) => diagnostic.getMessage().includes("EXEC-003")),
                `Expected EXEC-003 enforcement for non-exempt caller '${nonExemptCaller.userLogin}'`,
            );
            const nonExemptRemediate = await callUnary<AnalyzeRequest, RemediateResponse>(
                (req, md, opts, cb) => activeClient.remediate(req, md, opts, cb),
                iamRoleRequest,
            );
            assert.ok(
                nonExemptRemediate
                    .getRemediationsList()
                    .some((remediation) => remediation.getPolicyname() === "iam-002-require-bounded-iam-resources"),
                `Expected IAM-002 remediation for non-exempt caller '${nonExemptCaller.userLogin}'`,
            );
            const nonExemptStack = await callUnary<AnalyzeStackRequest, AnalyzeResponse>(
                (req, md, opts, cb) => activeClient.analyzeStack(req, md, opts, cb),
                stackRequest,
            );
            assert.ok(
                nonExemptStack
                    .getDiagnosticsList()
                    .some((diagnostic) => diagnostic.getMessage().includes("ESCAPE-011")),
                `Expected ESCAPE-011 enforcement for non-exempt caller '${nonExemptCaller.userLogin}'`,
            );
        }

        await callUnary<ConfigureAnalyzerRequest, Empty>(
            (req, md, opts, cb) => activeClient.configure(req, md, opts, cb),
            createConfiguredRequest({
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            }),
        );
        const exemptAnalyze = await callUnary<AnalyzeRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyze(req, md, opts, cb),
            badStackRequest,
        );
        assert.equal(exemptAnalyze.getDiagnosticsList().length, 0);
        const exemptRemediate = await callUnary<AnalyzeRequest, RemediateResponse>(
            (req, md, opts, cb) => activeClient.remediate(req, md, opts, cb),
            iamRoleRequest,
        );
        assert.equal(exemptRemediate.getRemediationsList().length, 0);
        const exemptStack = await callUnary<AnalyzeStackRequest, AnalyzeResponse>(
            (req, md, opts, cb) => activeClient.analyzeStack(req, md, opts, cb),
            stackRequest,
        );
        assert.equal(exemptStack.getDiagnosticsList().length, 0);
    } finally {
        client?.close();
        server?.stop();
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
