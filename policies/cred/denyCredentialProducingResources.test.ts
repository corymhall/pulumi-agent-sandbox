import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { credentialProducingResourceTypes, denyCredentialProducingResources } from "./denyCredentialProducingResources";

/**
 * Runs `CRED-006` with test resource inputs and returns its messages.
 */
async function getViolations(type: string, props: Record<string, unknown> = {}): Promise<string[]> {
    const validate = denyCredentialProducingResources.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("CRED-006 must define one resource validation function.");
    }

    const violations: string[] = [];
    await validate(
        {
            name: "test-resource",
            props,
            type,
            urn: `urn:pulumi:dev::test::${type}::test-resource`,
        } as ResourceValidationArgs,
        (message: string) => violations.push(message),
    );
    return violations;
}

void test("CRED-006 blocks each credential-producing resource type", async () => {
    for (const resourceType of credentialProducingResourceTypes) {
        assert.deepEqual(await getViolations(resourceType), [
            `CRED-006: Resource type '${resourceType}' can create or expose agent-usable credentials and is not permitted.`,
        ]);
    }
});

void test("CRED-006 blocks secret-generating Cognito clients", async () => {
    for (const resourceType of ["aws:cognito/userPoolClient:UserPoolClient", "aws-native:cognito:UserPoolClient"]) {
        assert.deepEqual(await getViolations(resourceType), []);
        assert.deepEqual(await getViolations(resourceType, { generateSecret: false }), []);
        assert.equal((await getViolations(resourceType, { generateSecret: true })).length, 1);
        assert.equal((await getViolations(resourceType, { generateSecret: "true" })).length, 1);
    }
});

void test("CRED-006 blocks retrieval of generated EC2 passwords", async () => {
    for (const resourceType of ["aws:ec2/instance:Instance", "aws:ec2/spotInstanceRequest:SpotInstanceRequest"]) {
        assert.deepEqual(await getViolations(resourceType), []);
        assert.deepEqual(await getViolations(resourceType, { getPasswordData: false }), []);
        assert.equal((await getViolations(resourceType, { getPasswordData: true })).length, 1);
    }
});

void test("CRED-006 requires public key material for AWS Native EC2 key pairs", async () => {
    assert.equal((await getViolations("aws-native:ec2:KeyPair")).length, 1);
    assert.equal((await getViolations("aws-native:ec2:KeyPair", { publicKeyMaterial: "" })).length, 1);
    assert.deepEqual(
        await getViolations("aws-native:ec2:KeyPair", {
            publicKeyMaterial: "ssh-ed25519 public-key-material",
        }),
        [],
    );
});

void test("CRED-006 propagates unknown security-critical properties to the Policy SDK", async () => {
    const unknownGenerateSecret = Object.defineProperty({}, "generateSecret", {
        enumerable: true,
        get: () => {
            throw new Error("unknown");
        },
    });
    const unknownPublicKey = Object.defineProperty({}, "publicKeyMaterial", {
        enumerable: true,
        get: () => {
            throw new Error("unknown");
        },
    });

    await assert.rejects(getViolations("aws:cognito/userPoolClient:UserPoolClient", unknownGenerateSecret), /unknown/);
    await assert.rejects(getViolations("aws-native:ec2:KeyPair", unknownPublicKey), /unknown/);
});

void test("CRED-006 does not include credential values in violation messages", async () => {
    const credential = "do-not-report-this-value";
    const violations = await getViolations("aws:cognito/userPoolClient:UserPoolClient", {
        generateSecret: credential,
    });

    assert.equal(violations.length, 1);
    assert.doesNotMatch(violations[0], new RegExp(credential));
});

void test("CRED-006 permits an ordinary resource", async () => {
    assert.deepEqual(await getViolations("aws:s3/bucket:Bucket"), []);
});
