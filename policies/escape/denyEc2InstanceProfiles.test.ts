import { strict as assert } from "node:assert";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { denyEc2InstanceProfiles } from "./denyEc2InstanceProfiles";

/**
 * Runs `ESCAPE-006` with test resource inputs and returns its messages.
 */
async function violations(type: string, props: Record<string, unknown>): Promise<string[]> {
    const validate = denyEc2InstanceProfiles.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("ESCAPE-006 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(
        { type, name: "test", props, urn: `urn:pulumi:dev::test::${type}::test` } as ResourceValidationArgs,
        (message: string) => result.push(message),
    );
    return result;
}

void test("ESCAPE-006 permits EC2 workloads without instance profiles", async () => {
    for (const type of [
        "aws:ec2/instance:Instance",
        "aws:ec2/launchConfiguration:LaunchConfiguration",
        "aws:ec2/launchTemplate:LaunchTemplate",
        "aws:ec2/spotInstanceRequest:SpotInstanceRequest",
        "aws-native:autoscaling:LaunchConfiguration",
        "aws-native:ec2:Instance",
    ]) {
        assert.deepEqual(await violations(type, {}), [], type);
    }
});

void test("ESCAPE-006 denies direct instance-profile properties", async () => {
    for (const type of [
        "aws:ec2/instance:Instance",
        "aws:ec2/launchConfiguration:LaunchConfiguration",
        "aws:ec2/spotInstanceRequest:SpotInstanceRequest",
        "aws-native:autoscaling:LaunchConfiguration",
        "aws-native:ec2:Instance",
    ]) {
        const result = await violations(type, { iamInstanceProfile: "protected-profile" });
        assert.equal(result.length, 1, type);
        assert.doesNotMatch(result[0], /protected-profile/);
    }
});

void test("ESCAPE-006 denies launch-template instance profiles", async () => {
    assert.equal(
        (await violations("aws:ec2/launchTemplate:LaunchTemplate", { iamInstanceProfile: { name: "profile" } })).length,
        1,
    );
    assert.equal(
        (
            await violations("aws-native:ec2:LaunchTemplate", {
                launchTemplateData: { iamInstanceProfile: { name: "profile" } },
            })
        ).length,
        1,
    );
});

void test("ESCAPE-006 denies spot-fleet launch-specification profiles", async () => {
    assert.equal(
        (
            await violations("aws:ec2/spotFleetRequest:SpotFleetRequest", {
                launchSpecifications: [{ iamInstanceProfileArn: "arn:aws:iam::123456789012:instance-profile/profile" }],
            })
        ).length,
        1,
    );
    assert.equal(
        (
            await violations("aws-native:ec2:SpotFleet", {
                spotFleetRequestConfigData: {
                    launchSpecifications: [{ iamInstanceProfile: { arn: "profile-arn" } }],
                },
            })
        ).length,
        1,
    );
});

void test("ESCAPE-006 propagates unknown instance-profile properties", async () => {
    const props = Object.defineProperty({}, "iamInstanceProfile", {
        enumerable: true,
        get: () => {
            throw new Error("unknown");
        },
    });
    await assert.rejects(violations("aws:ec2/instance:Instance", props), /unknown/);
});

void test("ESCAPE-006 ignores unrelated resources", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket", { iamInstanceProfile: "profile" }), []);
});
