import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import type { ResourceValidationArgs } from "@pulumi/policy";

import { deferredServiceNames } from "./deferredServiceNames";
import { deniedServiceNames } from "./deniedServiceNames";
import { credentialProducingResourceTypes, getResourceTypeDecision } from "./resourceTypeDecisions";
import { restrictResourceTypes } from "./restrictResourceTypes";
import { reviewedResourceTypes } from "./reviewedResourceTypes";

/**
 * Runs `EXEC-003` for one resource type and returns its messages.
 */
async function violations(resourceType: string): Promise<string[]> {
    const validate = restrictResourceTypes.validateResource;
    if (typeof validate !== "function") {
        throw new TypeError("EXEC-003 must define one resource validation function.");
    }
    const result: string[] = [];
    await validate(
        {
            type: resourceType,
            name: "test",
            props: {},
            urn: `urn:pulumi:dev::test::${resourceType}::test`,
        } as ResourceValidationArgs,
        (message: string) => result.push(message),
    );
    return result;
}

void test("EXEC-003 permits reviewed resource types from each supported package", async () => {
    assert.deepEqual(await violations("aws:s3/bucket:Bucket"), []);
    assert.deepEqual(await violations("aws-native:s3:Bucket"), []);
    assert.deepEqual(await violations("awsx:ec2:Vpc"), []);
});

void test("EXEC-003 permits root stack and provider resources", async () => {
    assert.deepEqual(await violations("pulumi:pulumi:Stack"), []);
    assert.deepEqual(await violations("pulumi:providers:aws"), []);
    assert.deepEqual(await violations("pulumi:providers:aws-native"), []);
});

void test("EXEC-003 denies unreviewed resource types", async () => {
    const result = await violations("aws:future/newResource:NewResource");
    assert.equal(result.length, 1);
    assert.match(result[0], /has not been reviewed/);
});

void test("EXEC-003 denies dynamic and credential-producing resource types", async () => {
    assert.equal((await violations("pulumi-nodejs:dynamic:Resource")).length, 1);
    assert.equal((await violations("pulumi-python:dynamic:Resource")).length, 1);
    for (const resourceType of credentialProducingResourceTypes) {
        assert.equal((await violations(resourceType)).length, 1, resourceType);
    }
});

void test("EXEC-003 denies unsupported IAM and account administration", async () => {
    assert.equal((await violations("aws:iam/user:User")).length, 1);
    assert.equal((await violations("aws:organizations/organization:Organization")).length, 1);
    assert.equal((await violations("aws-native:organizations:Organization")).length, 1);
});

void test("EXEC-003 permits IAM types owned by the bounded IAM policy", async () => {
    assert.deepEqual(await violations("aws:iam/role:Role"), []);
    assert.deepEqual(await violations("aws-native:iam:Role"), []);
});

void test("EXEC-003 denies indirect provisioning and automation", async () => {
    for (const resourceType of [
        "aws:cloudformation/stack:Stack",
        "aws-native:cloudformation:Stack",
        "aws:servicecatalog/provisionedProduct:ProvisionedProduct",
        "aws:ssm/document:Document",
        "aws:codebuild/project:Project",
        "aws:sfn/stateMachine:StateMachine",
        "aws:bedrock/agentAgent:AgentAgent",
    ]) {
        assert.equal((await violations(resourceType)).length, 1, resourceType);
    }
});

void test("EXEC-003 denies protected network and commercial commitment resources", async () => {
    for (const resourceType of [
        "aws:directconnect/connection:Connection",
        "aws:ec2/localGatewayRoute:LocalGatewayRoute",
        "aws:ec2/vpcEndpointConnectionAccepter:VpcEndpointConnectionAccepter",
        "aws:ec2/vpcEndpointService:VpcEndpointService",
        "aws:ec2/vpcEndpointServiceAllowedPrinciple:VpcEndpointServiceAllowedPrinciple",
        "aws:ec2/vpcPeeringConnection:VpcPeeringConnection",
        "aws:globalaccelerator/crossAccountAttachment:CrossAccountAttachment",
        "aws-native:ec2:LocalGatewayRoute",
        "aws-native:ec2:VPNConnection",
        "aws-native:ec2:VpcEndpointService",
        "aws-native:ec2:VpcEndpointServicePermissions",
        "aws-native:globalaccelerator:CrossAccountAttachment",
        "aws:ram/resourceShare:ResourceShare",
        "aws:rds/reservedInstance:ReservedInstance",
        "aws:savingsplans/savingsPlan:SavingsPlan",
    ]) {
        assert.equal((await violations(resourceType)).length, 1, resourceType);
    }
});

void test("EXEC-003 denies all AWS Shield resource types", async () => {
    const shieldResourceTypes = reviewedResourceTypes.filter(
        (resourceType) => resourceType.startsWith("aws:shield/") || resourceType.startsWith("aws-native:shield:"),
    );
    assert.ok(shieldResourceTypes.length > 0);
    for (const resourceType of shieldResourceTypes) {
        assert.equal((await violations(resourceType)).length, 1, resourceType);
    }
});

void test("EXEC-003 denies globally disabled modules and reviewed high-risk services", async () => {
    const deniedPrefixes = [
        "aws-native:auditmanager:",
        "aws-native:billing:",
        "aws-native:budgets:",
        "aws-native:chatbot:",
        "aws-native:cloudtrail:",
        "aws-native:sso:",
        "aws-native:transcribe:",
        "aws-native:transfer:",
        "aws-native:workspaces:",
        "aws-native:workspacesweb:",
        "aws:auditmanager/",
        "aws:billing/",
        "aws:budgets/",
        "aws:chatbot/",
        "aws:chime/",
        "aws:cloud9/",
        "aws:cloudtrail/",
        "aws:ssoadmin/",
        "aws:transcribe/",
        "aws:transfer/",
        "aws:uxc/",
        "aws:vpc/routeServer",
        "aws:workmail/",
        "aws:workspaces/",
        "aws:workspacesweb/",
        "awsx:cloudtrail:",
    ];
    for (const prefix of deniedPrefixes) {
        const resourceTypes = reviewedResourceTypes.filter((resourceType) => resourceType.startsWith(prefix));
        assert.ok(resourceTypes.length > 0, prefix);
        for (const resourceType of resourceTypes) {
            assert.equal((await violations(resourceType)).length, 1, resourceType);
        }
    }
});

void test("EXEC-003 permits only basic Route 53 hosted zones and records", async () => {
    for (const resourceType of [
        "aws:route53/record:Record",
        "aws:route53/zone:Zone",
        "aws-native:route53:HostedZone",
    ]) {
        assert.deepEqual(await violations(resourceType), [], resourceType);
    }
    for (const resourceType of reviewedResourceTypes.filter((candidate) => {
        const [packageName, moduleName] = candidate.split(":");
        const serviceName = packageName === "aws" ? moduleName.split("/")[0] : moduleName;
        return serviceName.startsWith("route53") && !serviceName.startsWith("route53domains");
    })) {
        if (
            resourceType !== "aws:route53/record:Record" &&
            resourceType !== "aws:route53/zone:Zone" &&
            resourceType !== "aws-native:route53:HostedZone"
        ) {
            assert.equal((await violations(resourceType)).length, 1, resourceType);
        }
    }
});

void test("EXEC-003 denies every resource in each deferred service", async () => {
    for (const serviceName of deferredServiceNames) {
        const resourceTypes = reviewedResourceTypes.filter((resourceType) => {
            const [packageName, moduleName] = resourceType.split(":");
            const resourceServiceName = packageName === "aws" ? moduleName.split("/")[0] : moduleName;
            return resourceServiceName === serviceName;
        });
        assert.ok(resourceTypes.length > 0, serviceName);
        for (const resourceType of resourceTypes) {
            const decision = getResourceTypeDecision(resourceType);
            assert.equal(decision?.decision, "deny", resourceType);
            assert.equal(decision.category, "deferred", resourceType);
            assert.equal((await violations(resourceType)).length, 1, resourceType);
        }
    }
});

void test("EXEC-003 denies every resource in each provider-independent denied service", async () => {
    for (const serviceName of deniedServiceNames) {
        const resourceTypes = reviewedResourceTypes.filter((resourceType) => {
            const [packageName, moduleName] = resourceType.split(":");
            const resourceServiceName = packageName === "aws" ? moduleName.split("/")[0] : moduleName;
            return resourceServiceName === serviceName;
        });
        assert.ok(resourceTypes.length > 0, serviceName);
        for (const resourceType of resourceTypes) {
            assert.equal((await violations(resourceType)).length, 1, resourceType);
        }
    }
});

void test("resource review registry and Markdown contain exactly the allowed resource types", () => {
    const expectedResourceTypes = reviewedResourceTypes.filter(
        (resourceType) => getResourceTypeDecision(resourceType)?.decision === "allow",
    );
    const reviewRecords = JSON.parse(readFileSync("policies/resource/resourceTypeReviews.json", "utf8")) as Array<{
        resourceType: string;
    }>;
    const reviewedResourceTypesFromMarkdown = readFileSync("policies/resource/reviewedResourceModules.md", "utf8")
        .split("\n")
        .flatMap((line) => /^- \[[ x]\] `([^`]+)`$/.exec(line)?.slice(1) ?? []);
    assert.deepEqual(reviewRecords.map((review) => review.resourceType).sort(), expectedResourceTypes.sort());
    assert.deepEqual(reviewedResourceTypesFromMarkdown.sort(), expectedResourceTypes);
});

void test("EXEC-003 classifies every checked-in provider resource type", () => {
    for (const resourceType of reviewedResourceTypes) {
        assert.ok(getResourceTypeDecision(resourceType), resourceType);
    }
});
