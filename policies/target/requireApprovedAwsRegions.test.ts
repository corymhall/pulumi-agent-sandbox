import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { PolicyProviderResource, ResourceValidationArgs } from "@pulumi/policy";

import { globalAwsRegion, primaryAwsRegion, requireApprovedAwsRegions } from "./requireApprovedAwsRegions";

/**
 * Creates a test provider resource for one package and Region.
 */
function provider(packageName: string, region: unknown = primaryAwsRegion): PolicyProviderResource {
    return {
        name: `${packageName}-provider`,
        props: { region },
        type: `pulumi:providers:${packageName}`,
        urn: `urn:pulumi:dev::test::pulumi:providers:${packageName}::${packageName}-provider`,
    };
}

/**
 * Runs `TARGET-002` with test resource and provider inputs.
 */
async function getViolations(
    type: string,
    props: Record<string, unknown> = {},
    resourceProvider?: PolicyProviderResource,
): Promise<string[]> {
    const validate = requireApprovedAwsRegions.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("TARGET-002 must define one resource validation function.");
    }

    const violations: string[] = [];
    await validate(
        {
            name: "test-resource",
            props,
            provider: resourceProvider,
            type,
            urn: `urn:pulumi:dev::test::${type}::test-resource`,
        } as ResourceValidationArgs,
        (message: string) => violations.push(message),
    );
    return violations;
}

void test("TARGET-002 requires explicit us-east-2 AWS provider configuration", async () => {
    assert.deepEqual(await getViolations("pulumi:providers:aws", { region: primaryAwsRegion }), []);
    assert.equal((await getViolations("pulumi:providers:aws", {})).length, 1);
    assert.equal((await getViolations("pulumi:providers:aws", { region: "us-west-2" })).length, 1);
});

void test("TARGET-002 accepts AWS resources that inherit or repeat the provider Region", async () => {
    const awsProvider = provider("aws");
    assert.deepEqual(await getViolations("aws:s3/bucket:Bucket", {}, awsProvider), []);
    assert.deepEqual(await getViolations("aws:s3/bucket:Bucket", { region: primaryAwsRegion }, awsProvider), []);
});

void test("TARGET-002 requires an associated matching provider", async () => {
    assert.equal((await getViolations("aws:s3/bucket:Bucket")).length, 1);
    assert.equal((await getViolations("aws:s3/bucket:Bucket", {}, provider("aws-native"))).length, 1);
});

void test("TARGET-002 rejects an unapproved provider or resource Region", async () => {
    assert.equal((await getViolations("aws:s3/bucket:Bucket", {}, provider("aws", "us-west-2"))).length, 1);
    assert.equal((await getViolations("aws:s3/bucket:Bucket", { region: "us-west-2" }, provider("aws"))).length, 1);
    assert.equal((await getViolations("aws:s3/bucket:Bucket", { region: globalAwsRegion }, provider("aws"))).length, 1);
});

void test("TARGET-002 permits us-east-1 for ACM certificate resources", async () => {
    const awsProvider = provider("aws");
    for (const type of ["aws:acm/certificate:Certificate", "aws:acm/certificateValidation:CertificateValidation"]) {
        assert.deepEqual(await getViolations(type, { region: globalAwsRegion }, awsProvider), []);
    }
});

void test("TARGET-002 permits us-east-1 only for CloudFront-scoped WAF resources", async () => {
    const awsProvider = provider("aws");
    assert.deepEqual(
        await getViolations("aws:wafv2/webAcl:WebAcl", { region: globalAwsRegion, scope: "CLOUDFRONT" }, awsProvider),
        [],
    );
    assert.equal(
        (await getViolations("aws:wafv2/webAcl:WebAcl", { region: globalAwsRegion, scope: "REGIONAL" }, awsProvider))
            .length,
        1,
    );
});

void test("TARGET-002 applies the primary Region to aws-native resources", async () => {
    assert.deepEqual(await getViolations("pulumi:providers:aws-native", { region: primaryAwsRegion }), []);
    assert.deepEqual(await getViolations("aws-native:s3:Bucket", {}, provider("aws-native")), []);
});

void test("TARGET-002 does not apply directly to awsx components", async () => {
    assert.deepEqual(await getViolations("awsx:ec2:Vpc"), []);
});

void test("TARGET-002 propagates unknown Region values to the Policy SDK", async () => {
    const unknownProps = Object.defineProperty({}, "region", {
        get: () => {
            throw new Error("unknown");
        },
    });

    await assert.rejects(getViolations("pulumi:providers:aws", unknownProps), /unknown/);
    await assert.rejects(getViolations("aws:s3/bucket:Bucket", unknownProps, provider("aws")), /unknown/);
});
