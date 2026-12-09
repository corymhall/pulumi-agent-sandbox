import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { PolicyResource } from "@pulumi/policy";

import { sandboxPolicyNames } from "../../shared/sandboxDefaults";
import {
    callerExemptionPropertySchema,
    type ConfiguredStackValidationArgs,
    type ConfiguredStackValidationPolicy,
    isExemptPersonalCaller,
    withCallerExemption,
} from "./callerExemption";
import type { ConfiguredValidationPolicy } from "./configuredValidation";
import { requireSameStackWorkloadRoles } from "./escape/requireSameStackWorkloadRoles";
import { requireBoundedIamResources } from "./iam/requireBoundedIamResources";
import { policies } from "./index";
import { restrictResourceTypes } from "./resource/restrictResourceTypes";
import { configuredValidationArgs } from "./testing/resourceValidation";

/**
 * Throws when a test invokes an SDK method intentionally omitted from lightweight stack fixtures.
 */
function unsupportedStackOperation(): never {
    throw new Error("The stack validation fixture does not implement this SDK operation.");
}

/**
 * Creates a complete `PolicyResource` fixture with no dependency-lookup callbacks needed by `ESCAPE-011`.
 */
function stackResourceFixture(type: string, name: string, props: Record<string, unknown>): PolicyResource {
    return {
        type,
        name,
        urn: `urn:pulumi:dev::test::${type}::${name}`,
        props,
        opts: {
            protect: false,
            ignoreChanges: [],
            aliases: [],
            customTimeouts: { createSeconds: 0, updateSeconds: 0, deleteSeconds: 0 },
            additionalSecretOutputs: [],
        },
        dependencies: [],
        propertyDependencies: {},
        isType: unsupportedStackOperation,
        asType: unsupportedStackOperation,
    };
}

/**
 * Creates stack validation arguments carrying a fixed configuration contract for exemption tests.
 */
function configuredStackArgs<TConfig extends object>(
    resources: PolicyResource[],
    config: TConfig,
): ConfiguredStackValidationArgs<TConfig> {
    return {
        resources,
        stackTags: new Map<string, string>(),
        /**
         * Returns the test policy configuration object.
         */
        getConfig: () => config,
        notApplicable: unsupportedStackOperation,
    };
}

/**
 * Evaluates a `ConfiguredValidationPolicy` and returns all reported violation messages.
 */
async function collectConfiguredViolations<TConfig extends object>(
    policy: ConfiguredValidationPolicy<TConfig>,
    resourceType: string,
    props: Record<string, unknown>,
    config: TConfig,
): Promise<string[]> {
    const messages: string[] = [];
    const args = configuredValidationArgs({ type: resourceType, props }, config);
    await policy.validateResource(args, (message: string) => {
        messages.push(message);
    });
    return messages;
}

void test("isExemptPersonalCaller permits only matching non-empty personal user logins", () => {
    assert.equal(
        isExemptPersonalCaller({
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        }),
        true,
    );
    assert.equal(
        isExemptPersonalCaller({
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: [123, null, "example-admin"],
            },
        }),
        true,
    );
});

void test("isExemptPersonalCaller fails closed on non-personal, unallowlisted, missing, and malformed inputs", () => {
    const rejectedConfigs: readonly unknown[] = [
        undefined,
        null,
        "personal",
        [],
        {},
        { callerExemption: undefined },
        { callerExemption: null },
        { callerExemption: "personal" },
        { callerExemption: [] },
        {
            callerExemption: {
                tokenType: "team",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "organization",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "web",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: 123,
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "other-user",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "EXAMPLE-ADMIN",
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "",
                exemptPersonalUsers: [""],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: undefined,
                exemptPersonalUsers: ["example-admin"],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: 42,
                exemptPersonalUsers: ["42"],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: [],
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: "example-admin",
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: { "0": "example-admin" },
            },
        },
        {
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: [123, null, undefined],
            },
        },
    ];

    for (const rejectedConfig of rejectedConfigs) {
        assert.equal(isExemptPersonalCaller(rejectedConfig), false);
    }
});

void test("withCallerExemption bypasses single and array resource validators only for allowlisted personal callers", async () => {
    const execAdapter: ConfiguredValidationPolicy<Record<string, unknown>> = {
        ...restrictResourceTypes,
        /**
         * Delegates to `EXEC-003` using an unsupported generic config handle since `EXEC-003` ignores config.
         */
        validateResource: (args, reportViolation) => {
            const inner = restrictResourceTypes.validateResource;
            if (typeof inner !== "function") {
                throw new TypeError("EXEC-003 must define a single validator function.");
            }
            return inner({ ...args, getConfig: unsupportedStackOperation }, reportViolation);
        },
    };
    const wrappedExec = withCallerExemption(execAdapter);

    const exemptConfig = {
        callerExemption: {
            tokenType: "personal",
            userLogin: "example-admin",
            exemptPersonalUsers: ["example-admin"],
        },
    };
    const teamConfig = {
        callerExemption: {
            tokenType: "team",
            userLogin: "team-account:agent",
            exemptPersonalUsers: ["example-admin"],
        },
    };

    assert.deepEqual(
        await collectConfiguredViolations(wrappedExec, "aws:cloudformation/stack:Stack", {}, exemptConfig),
        [],
    );
    assert.match(
        (await collectConfiguredViolations(wrappedExec, "aws:cloudformation/stack:Stack", {}, teamConfig)).join("\n"),
        /EXEC-003/,
    );
    assert.match(
        (await collectConfiguredViolations(wrappedExec, "aws:cloudformation/stack:Stack", {}, {})).join("\n"),
        /EXEC-003/,
    );

    const calls: string[] = [];
    const arrayPolicy = withCallerExemption({
        name: "test-array-validators",
        description: "Test policy using an array of resource validators.",
        enforcementLevel: "mandatory",
        validateResource: [
            (args, reportViolation) => {
                calls.push(`first:${String(args.type)}`);
                reportViolation("first violation");
            },
            (args, reportViolation) => {
                calls.push(`second:${String(args.type)}`);
                reportViolation("second violation");
            },
        ],
    });
    assert.equal(Array.isArray(arrayPolicy.validateResource), true);
    assert.equal(Array.isArray(arrayPolicy.validateResource) ? arrayPolicy.validateResource.length : 0, 2);
    assert.equal(arrayPolicy.configSchema?.properties["callerExemption"] !== undefined, true);
    assert.deepEqual(calls, []);
});

void test("withCallerExemption skips IAM-002 remediation and validation without mutating props for exempt personal callers", async () => {
    const wrappedIam = withCallerExemption(requireBoundedIamResources);

    const baseIamConfig = {
        permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/sandbox-boundary",
        iamPathPrefix: "/sandbox-agent/",
    };

    const exemptProps: Record<string, unknown> = {
        assumeRolePolicy: "{}",
    };
    const exemptResult = wrappedIam.remediateResource(
        configuredValidationArgs(
            { type: "aws:iam/role:Role", props: exemptProps },
            {
                ...baseIamConfig,
                callerExemption: {
                    tokenType: "personal",
                    userLogin: "example-admin",
                    exemptPersonalUsers: ["example-admin"],
                },
            },
        ),
    );
    assert.equal(exemptResult, undefined);
    assert.deepEqual(exemptProps, { assumeRolePolicy: "{}" });

    const teamProps: Record<string, unknown> = {
        assumeRolePolicy: "{}",
    };
    const teamResult = wrappedIam.remediateResource(
        configuredValidationArgs(
            { type: "aws:iam/role:Role", props: teamProps },
            {
                ...baseIamConfig,
                callerExemption: {
                    tokenType: "team",
                    userLogin: "team-account:agent",
                    exemptPersonalUsers: ["example-admin"],
                },
            },
        ),
    );
    assert.deepEqual(teamResult, {
        assumeRolePolicy: "{}",
        path: "/sandbox-agent/",
        permissionsBoundary: "arn:aws:iam::123456789012:policy/sandbox-boundary",
    });

    assert.deepEqual(
        await collectConfiguredViolations(
            wrappedIam,
            "aws:iam/role:Role",
            { assumeRolePolicy: "{}" },
            {
                ...baseIamConfig,
                callerExemption: {
                    tokenType: "personal",
                    userLogin: "example-admin",
                    exemptPersonalUsers: ["example-admin"],
                },
            },
        ),
        [],
    );
    assert.match(
        (
            await collectConfiguredViolations(
                wrappedIam,
                "aws:iam/role:Role",
                { assumeRolePolicy: "{}" },
                {
                    ...baseIamConfig,
                    callerExemption: {
                        tokenType: "team",
                        userLogin: "team-account:agent",
                        exemptPersonalUsers: ["example-admin"],
                    },
                },
            )
        ).join("\n"),
        /IAM-002/,
    );
});

void test("withCallerExemption bypasses stack validation only for allowlisted personal callers", async () => {
    const stackAdapter: ConfiguredStackValidationPolicy<Record<string, unknown>> = {
        ...requireSameStackWorkloadRoles,
        /**
         * Delegates to `ESCAPE-011` while keeping `callerExemption` reading on the wrapper boundary.
         */
        validateStack: (args, reportViolation) =>
            requireSameStackWorkloadRoles.validateStack(
                { ...args, getConfig: unsupportedStackOperation },
                reportViolation,
            ),
    };
    const wrappedStackPolicy = withCallerExemption(stackAdapter);
    const externalLambdaResource = stackResourceFixture("aws:lambda/function:Function", "fn", {
        role: "arn:aws:iam::123456789012:role/external",
    });

    const exemptViolations: string[] = [];
    await wrappedStackPolicy.validateStack(
        configuredStackArgs([externalLambdaResource], {
            callerExemption: {
                tokenType: "personal",
                userLogin: "example-admin",
                exemptPersonalUsers: ["example-admin"],
            },
        }),
        (message: string) => {
            exemptViolations.push(message);
        },
    );
    assert.deepEqual(exemptViolations, []);

    const teamViolations: string[] = [];
    await wrappedStackPolicy.validateStack(
        configuredStackArgs([externalLambdaResource], {
            callerExemption: {
                tokenType: "team",
                userLogin: "team-account:agent",
                exemptPersonalUsers: ["example-admin"],
            },
        }),
        (message: string) => {
            teamViolations.push(message);
        },
    );
    assert.equal(teamViolations.length, 1);
    assert.match(teamViolations[0] ?? "", /ESCAPE-011/);
});

void test("exported policies match shared policy names, expose optional callerExemption schema, and preserve required keys", () => {
    assert.deepEqual(
        policies.map((policy) => policy.name),
        [...sandboxPolicyNames],
    );

    const iam002 = policies.find((policy) => policy.name === "iam-002-require-bounded-iam-resources");
    assert.ok(iam002, "Expected IAM-002 policy in policies export.");
    assert.deepEqual(iam002.configSchema?.required, ["permissionsBoundaryArn"]);

    const integration001 = policies.find((policy) => policy.name === "integration-001-allow-s3-lambda-invocation");
    assert.ok(integration001, "Expected INTEGRATION-001 policy in policies export.");
    assert.deepEqual(integration001.configSchema?.required, ["sandboxAccountId", "sandboxNamePrefix"]);

    for (const policy of policies) {
        assert.deepEqual(
            policy.configSchema?.properties["callerExemption"],
            callerExemptionPropertySchema,
            policy.name,
        );
        assert.equal(policy.configSchema?.required?.includes("callerExemption") ?? false, false, policy.name);
    }
});
