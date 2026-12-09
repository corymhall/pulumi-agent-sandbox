import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ConfiguredValidationArgs } from "../configuredValidation";
import {
    configuredValidationArgs,
    PreviewUnknownError,
    unknownCheckingProxy,
    unknownPreviewValue,
    unwrapProxyTarget,
} from "../testing/resourceValidation";
import { requireBoundedIamResources } from "./requireBoundedIamResources";

/**
 * Trusted bounded-IAM configuration with optional naming/path prefixes enabled.
 */
const prefixedConfig = {
    iamNamePrefix: "sandbox-",
    iamPathPrefix: "/sandbox/",
    permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/sandbox-boundary",
};

/**
 * Minimal bounded-IAM configuration allowing auto-named roles and default paths.
 */
const boundaryOnlyConfig = {
    permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/sandbox-boundary",
};

/**
 * Bounded-IAM configuration enabling path auto-remediation without requiring name prefixes.
 */
const pathRemediatedConfig = {
    iamPathPrefix: "/sandbox-agent/",
    permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/sandbox-boundary",
};

/**
 * Union of bounded-IAM test configurations.
 */
type TestBoundedIamConfig = typeof prefixedConfig | typeof boundaryOnlyConfig | typeof pathRemediatedConfig;

/**
 * Creates resource validation arguments with trusted bounded-IAM test configuration.
 */
function args(
    type: string,
    props: Record<string, unknown>,
    config: TestBoundedIamConfig = prefixedConfig,
): ConfiguredValidationArgs<TestBoundedIamConfig> {
    return configuredValidationArgs({ type, props }, config);
}

/**
 * Runs `IAM-002` validation and returns its messages.
 */
async function violations(
    type: string,
    props: Record<string, unknown>,
    config: TestBoundedIamConfig = prefixedConfig,
): Promise<string[]> {
    const validate = requireBoundedIamResources.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("IAM-002 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(args(type, props, config), (message) => result.push(message));
    return result;
}

/**
 * Runs `IAM-002` remediation and returns changed resource properties.
 */
async function remediate(
    type: string,
    props: Record<string, unknown>,
    config: TestBoundedIamConfig = prefixedConfig,
): Promise<Record<string, unknown> | undefined> {
    return requireBoundedIamResources.remediateResource(args(type, props, config));
}

void test("IAM-002 attaches and replaces the trusted permissions boundary", async () => {
    const original = {
        name: "sandbox-role",
        path: "/sandbox/roles/",
        description: "preserve me",
    };
    const remediated = await remediate("aws:iam/role:Role", original);
    assert.ok(remediated);
    assert.deepEqual(unwrapProxyTarget(remediated), {
        ...original,
        permissionsBoundary: prefixedConfig.permissionsBoundaryArn,
    });

    const replaced = await remediate("aws-native:iam:Role", {
        roleName: "sandbox-role",
        path: "/sandbox/roles/",
        permissionsBoundary: "arn:aws:iam::123456789012:policy/other",
    });
    assert.equal(replaced?.permissionsBoundary, prefixedConfig.permissionsBoundaryArn);
});

void test("IAM-002 remediates permissions boundary without reading unknown sibling properties", async () => {
    const raw: Record<string, unknown> = {
        description: unknownPreviewValue,
        tags: { env: unknownPreviewValue },
    };
    const proxy = unknownCheckingProxy(raw);
    const remediated = await remediate("aws:iam/role:Role", proxy, boundaryOnlyConfig);
    assert.ok(remediated);
    const target = unwrapProxyTarget(remediated);
    assert.equal(target.permissionsBoundary, boundaryOnlyConfig.permissionsBoundaryArn);
    assert.equal(target.description, unknownPreviewValue);
});

void test("IAM-002 leaves a correct boundary unchanged", async () => {
    assert.equal(
        await remediate("aws:iam/role:Role", {
            name: "sandbox-role",
            path: "/sandbox/",
            permissionsBoundary: prefixedConfig.permissionsBoundaryArn,
        }),
        undefined,
    );
});

void test("IAM-002 allows auto-named roles and default paths when prefixes are not configured", async () => {
    assert.deepEqual(
        await violations(
            "aws:iam/role:Role",
            { permissionsBoundary: boundaryOnlyConfig.permissionsBoundaryArn },
            boundaryOnlyConfig,
        ),
        [],
    );
    assert.deepEqual(
        await violations(
            "aws-native:iam:Role",
            { permissionsBoundary: boundaryOnlyConfig.permissionsBoundaryArn },
            boundaryOnlyConfig,
        ),
        [],
    );
    assert.deepEqual(
        await violations(
            "aws:iam/rolePolicyAttachment:RolePolicyAttachment",
            { role: "my-repro-role" },
            boundaryOnlyConfig,
        ),
        [],
    );
    assert.equal((await violations("aws:iam/role:Role", {}, boundaryOnlyConfig)).length, 1);
    assert.equal(
        (await violations("aws-native:iam:ManagedPolicy", { users: ["protected-user"] }, boundaryOnlyConfig)).length,
        1,
    );
});

void test("IAM-002 validates bounded roles from both AWS providers when prefixes are configured", async () => {
    assert.deepEqual(
        await violations("aws:iam/role:Role", {
            name: "sandbox-role",
            path: "/sandbox/roles/",
            permissionsBoundary: prefixedConfig.permissionsBoundaryArn,
        }),
        [],
    );
    assert.deepEqual(
        await violations("aws-native:iam:Role", {
            roleName: "sandbox-role",
            path: "/sandbox/roles/",
            permissionsBoundary: prefixedConfig.permissionsBoundaryArn,
        }),
        [],
    );
});

void test("IAM-002 rejects missing boundaries and identities outside the configured scope", async () => {
    assert.equal(
        (await violations("aws:iam/role:Role", { name: "outside-role", path: "/", permissionsBoundary: "other" }))
            .length,
        3,
    );
});

void test("IAM-002 permits attachments only to sandbox roles when name prefix is configured", async () => {
    assert.deepEqual(
        await violations("aws:iam/rolePolicyAttachment:RolePolicyAttachment", { role: "sandbox-role" }),
        [],
    );
    assert.equal(
        (await violations("aws:iam/rolePolicyAttachment:RolePolicyAttachment", { role: "protected-role" })).length,
        1,
    );
});

void test("IAM-002 denies protected attachment targets", async () => {
    assert.equal(
        (
            await violations("aws-native:iam:ManagedPolicy", {
                managedPolicyName: "sandbox-policy",
                path: "/sandbox/",
                users: ["protected-user"],
            })
        ).length,
        1,
    );
});

void test("IAM-002 propagates unknown permissionsBoundary during remediation", async () => {
    const proxy = unknownCheckingProxy({ permissionsBoundary: unknownPreviewValue });
    await assert.rejects(() => remediate("aws:iam/role:Role", proxy, boundaryOnlyConfig), PreviewUnknownError);
});

void test("IAM-002 remediates default or empty paths across all path-bearing IAM resources", async () => {
    const pathBearingTypes = [
        "aws:iam/role:Role",
        "aws-native:iam:Role",
        "aws:iam/policy:Policy",
        "aws-native:iam:ManagedPolicy",
        "aws:iam/instanceProfile:InstanceProfile",
        "aws-native:iam:InstanceProfile",
    ];
    for (const resourceType of pathBearingTypes) {
        const isRole = resourceType.endsWith("Role");
        for (const initialPath of [undefined, "", "/"]) {
            const raw: Record<string, unknown> = {
                description: unknownPreviewValue,
                ...(initialPath === undefined ? {} : { path: initialPath }),
            };
            const remediated = await remediate(resourceType, unknownCheckingProxy(raw), pathRemediatedConfig);
            assert.ok(remediated, `${resourceType} path=${String(initialPath)}`);
            const target = unwrapProxyTarget(remediated);
            assert.equal(target.path, "/sandbox-agent/", `${resourceType} path=${String(initialPath)}`);
            if (isRole) {
                assert.equal(target.permissionsBoundary, pathRemediatedConfig.permissionsBoundaryArn);
            }
            assert.equal(target.description, unknownPreviewValue);
        }

        const subpathProps: Record<string, unknown> = {
            path: "/sandbox-agent/sub/",
            ...(isRole ? { permissionsBoundary: pathRemediatedConfig.permissionsBoundaryArn } : {}),
        };
        assert.equal(await remediate(resourceType, subpathProps, pathRemediatedConfig), undefined);
        assert.deepEqual(await violations(resourceType, subpathProps, pathRemediatedConfig), []);

        const otherPathProps: Record<string, unknown> = {
            path: "/other/",
            ...(isRole ? { permissionsBoundary: pathRemediatedConfig.permissionsBoundaryArn } : {}),
        };
        assert.equal(await remediate(resourceType, otherPathProps, pathRemediatedConfig), undefined);
        assert.equal((await violations(resourceType, otherPathProps, pathRemediatedConfig)).length, 1);
    }

    for (const badPath of ["/sandbox-agent/sub", "/sandbox-agent/../other/", "/sandbox-agent//sub/"]) {
        assert.equal(
            (
                await violations(
                    "aws:iam/role:Role",
                    { path: badPath, permissionsBoundary: pathRemediatedConfig.permissionsBoundaryArn },
                    pathRemediatedConfig,
                )
            ).length,
            1,
            `badPath=${badPath}`,
        );
    }
});

void test("IAM-002 does not mutate permissionsBoundary when reading unknown path throws during preview", async () => {
    const raw: Record<string, unknown> = { path: unknownPreviewValue };
    await assert.rejects(
        () => remediate("aws:iam/role:Role", unknownCheckingProxy(raw), pathRemediatedConfig),
        PreviewUnknownError,
    );
    assert.equal("permissionsBoundary" in raw, false);
});

void test("IAM-002 rejects managed policies colliding with the permissions boundary", async () => {
    assert.equal(
        (await violations("aws:iam/policy:Policy", { name: "sandbox-boundary" }, boundaryOnlyConfig)).length,
        1,
    );
    assert.equal(
        (await violations("aws:iam/policy:Policy", { name: "Sandbox-Boundary", path: "" }, boundaryOnlyConfig)).length,
        1,
    );
    assert.deepEqual(await violations("aws:iam/policy:Policy", { namePrefix: "sandbox-" }, boundaryOnlyConfig), []);
    const uniqueConfig = {
        permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/sandbox-202612071900001234567890ab",
    };
    assert.equal(
        (
            await violations(
                "aws:iam/policy:Policy",
                { namePrefix: "sandbox-" },
                configuredValidationArgs({ type: "aws:iam/policy:Policy", props: {} }, uniqueConfig).getConfig(),
            )
        ).length,
        1,
    );
    assert.equal(
        (
            await violations(
                "aws-native:iam:ManagedPolicy",
                { managedPolicyName: "sandbox-boundary", path: "/" },
                boundaryOnlyConfig,
            )
        ).length,
        1,
    );
    assert.deepEqual(
        await violations(
            "aws-native:iam:ManagedPolicy",
            { managedPolicyName: "sandbox-boundary", path: "/other/" },
            boundaryOnlyConfig,
        ),
        [],
    );

    const trailingSlashConfig = {
        permissionsBoundaryArn: "arn:aws:iam::123456789012:policy/foo/",
    };
    const trailingViolations: string[] = [];
    const validate = requireBoundedIamResources.validateResource;
    assert.equal(typeof validate, "function");
    await validate(
        configuredValidationArgs({ type: "aws:iam/policy:Policy", props: { name: "foo" } }, trailingSlashConfig),
        (msg) => trailingViolations.push(msg),
    );
    assert.equal(trailingViolations.length, 1);
});

void test("IAM-002 ignores non-IAM resources", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", {}), []);
    assert.equal(await remediate("aws:s3/bucket:Bucket", {}), undefined);
});
