import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { PolicyProviderResource } from "@pulumi/policy";

import { resourceValidationArgs } from "../testing/resourceValidation";
import { approvedAwsRegions, requireApprovedAwsRegions } from "./requireApprovedAwsRegions";

/**
 * Creates a test provider resource for one package and Region.
 */
function provider(packageName: string, region: unknown = "us-east-2"): PolicyProviderResource {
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
        resourceValidationArgs({ name: "test-resource", props, provider: resourceProvider, type }),
        (message: string) => violations.push(message),
    );
    return violations;
}

void test("TARGET-002 accepts approved AWS and AWS Native provider Regions", async () => {
    for (const region of approvedAwsRegions) {
        assert.deepEqual(await getViolations("pulumi:providers:aws", { region }), [], region);
        assert.deepEqual(await getViolations("pulumi:providers:aws-native", { region }), [], region);
    }
    assert.equal((await getViolations("pulumi:providers:aws", {})).length, 1);
    assert.equal((await getViolations("pulumi:providers:aws", { region: "eu-west-1" })).length, 1);
    assert.equal((await getViolations("pulumi:providers:aws-native", { region: "eu-west-1" })).length, 1);
});

void test("TARGET-002 accepts resources that inherit or override with an approved Region", async () => {
    for (const providerRegion of approvedAwsRegions) {
        const awsProvider = provider("aws", providerRegion);
        const nativeProvider = provider("aws-native", providerRegion);
        assert.deepEqual(await getViolations("aws:s3/bucket:Bucket", {}, awsProvider), []);
        assert.deepEqual(await getViolations("aws-native:s3:Bucket", {}, nativeProvider), []);
        for (const resourceRegion of approvedAwsRegions) {
            assert.deepEqual(await getViolations("aws:s3/bucket:Bucket", { region: resourceRegion }, awsProvider), []);
            assert.deepEqual(
                await getViolations(
                    "aws-native:certificatemanager:Certificate",
                    { region: resourceRegion },
                    nativeProvider,
                ),
                [],
            );
        }
    }
});

void test("TARGET-002 requires an associated matching provider", async () => {
    assert.equal((await getViolations("aws:s3/bucket:Bucket")).length, 1);
    assert.equal((await getViolations("aws:s3/bucket:Bucket", {}, provider("aws-native"))).length, 1);
});

void test("TARGET-002 rejects an unapproved provider or resource Region", async () => {
    assert.equal((await getViolations("aws:s3/bucket:Bucket", {}, provider("aws", "eu-west-1"))).length, 1);
    assert.equal((await getViolations("aws:s3/bucket:Bucket", { region: "eu-west-1" }, provider("aws"))).length, 1);
    assert.equal((await getViolations("aws:s3/bucket:Bucket", { region: 42 }, provider("aws"))).length, 1);
    assert.equal((await getViolations("aws-native:s3:Bucket", {}, provider("aws-native", "ap-southeast-1"))).length, 1);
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

void test("TARGET-002 validates DynamoDB Global Table replica and witness Regions", async () => {
    const awsProvider = provider("aws", "us-east-2");
    assert.deepEqual(
        await getViolations(
            "aws:dynamodb/table:Table",
            { replicas: [{ regionName: "us-west-2" }], globalTableWitness: { regionName: "us-east-1" } },
            awsProvider,
        ),
        [],
    );
    assert.equal(
        (await getViolations("aws:dynamodb/table:Table", { replicas: [{ regionName: "eu-west-1" }] }, awsProvider))
            .length,
        1,
    );
    assert.equal(
        (
            await getViolations(
                "aws:dynamodb/table:Table",
                { globalTableWitness: { regionName: "ap-southeast-1" } },
                awsProvider,
            )
        ).length,
        1,
    );
    assert.equal((await getViolations("aws:dynamodb/table:Table", { replicas: "us-west-2" }, awsProvider)).length, 1);
    assert.equal((await getViolations("aws:dynamodb/table:Table", { replicas: ["us-west-2"] }, awsProvider)).length, 1);
    assert.equal(
        (await getViolations("aws:dynamodb/table:Table", { globalTableWitness: "us-east-1" }, awsProvider)).length,
        1,
    );
    const unknownReplica = {
        replicas: [
            Object.defineProperty({}, "regionName", {
                get: () => {
                    throw new Error("unknown replica region");
                },
            }),
        ],
    };
    await assert.rejects(
        getViolations("aws:dynamodb/table:Table", unknownReplica, awsProvider),
        /unknown replica region/,
    );
});
