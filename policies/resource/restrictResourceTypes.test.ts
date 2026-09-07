import { strict as assert } from "node:assert";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { resourceValidationArgs } from "../testing/resourceValidation";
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
    await validate(resourceValidationArgs({ type: resourceType }), (message: string) => result.push(message));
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
    assert.match(result.join("\n"), /has not been reviewed/);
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

/**
 * Extracts the service segment used by provider inventory tests. Missing package,
 * module, or AWS service segments fail the test instead of being silently skipped.
 */
function reviewedServiceName(resourceType: string): string {
    const [packageName, moduleName] = resourceType.split(":");
    assert.ok(packageName && moduleName, `Invalid reviewed resource token: ${resourceType}`);
    if (packageName !== "aws") {
        return moduleName;
    }
    const [serviceName] = moduleName.split("/");
    assert.ok(serviceName, `Missing service in reviewed resource token: ${resourceType}`);
    return serviceName;
}

void test("reviewed service extraction rejects missing token segments", () => {
    assert.equal(reviewedServiceName("aws:route53/zone:Zone"), "route53");
    assert.equal(reviewedServiceName("aws-native:route53:HostedZone"), "route53");
    assert.equal(reviewedServiceName("awsx:ec2:Vpc"), "ec2");
    for (const token of ["", "aws", "aws::Role", ":iam:Role", "aws:/role:Role"]) {
        assert.throws(() => reviewedServiceName(token), { name: "AssertionError" });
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
        const serviceName = reviewedServiceName(candidate);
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
        const resourceTypes = reviewedResourceTypes.filter(
            (resourceType) => reviewedServiceName(resourceType) === serviceName,
        );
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
        const resourceTypes = reviewedResourceTypes.filter(
            (resourceType) => reviewedServiceName(resourceType) === serviceName,
        );
        assert.ok(resourceTypes.length > 0, serviceName);
        for (const resourceType of resourceTypes) {
            assert.equal((await violations(resourceType)).length, 1, resourceType);
        }
    }
});

/**
 * The registry field used by the inventory test. Other review metadata remains
 * outside this projection and is not claimed to have been validated here.
 */
interface ReviewRecord {
    /**
     * Exact resource token recorded in the registry.
     */
    resourceType: string;
}

/**
 * Checks the resource token without reading unrelated registry metadata.
 * Errors from getters are allowed to propagate.
 */
function isReviewRecord(value: unknown): value is ReviewRecord {
    return (
        typeof value === "object" &&
        value !== null &&
        !Array.isArray(value) &&
        "resourceType" in value &&
        typeof value.resourceType === "string"
    );
}

/**
 * Checks every registry entry before exposing its resource token to the test.
 */
function isReviewRecords(value: unknown): value is ReviewRecord[] {
    return Array.isArray(value) && value.every(isReviewRecord);
}

/**
 * Validates the registry projection needed for inventory comparison. Rejects
 * missing or incorrectly typed tokens instead of asserting a JSON result type.
 */
function readReviewRecords(value: unknown): readonly ReviewRecord[] {
    if (!isReviewRecords(value)) {
        throw new TypeError("Review registry must be an array of objects with string resourceType fields.");
    }
    return value;
}

void test("review registry input requires an array of string resource tokens", () => {
    assert.deepEqual(readReviewRecords([{ resourceType: "aws:s3/bucket:Bucket" }]), [
        { resourceType: "aws:s3/bucket:Bucket" },
    ]);
    for (const value of [null, {}, [null], [{}], [{ resourceType: 42 }], [{ resourceType: { token: "invalid" } }]]) {
        assert.throws(() => readReviewRecords(value), {
            name: "TypeError",
            message: "Review registry must be an array of objects with string resourceType fields.",
        });
    }
    const unknown = new Error("unknown resource token");
    const record = {
        /**
         * Simulates an unreadable required field without claiming a valid token.
         */
        get resourceType(): never {
            throw unknown;
        },
    };
    assert.throws(
        () => readReviewRecords([record]),
        (error: unknown) => error === unknown,
    );
});

void test("resource review registry and Markdown contain exactly the allowed resource types", () => {
    const expectedResourceTypes = reviewedResourceTypes.filter(
        (resourceType) => getResourceTypeDecision(resourceType)?.decision === "allow",
    );
    const rawReviews: unknown = JSON.parse(readFileSync("policies/resource/resourceTypeReviews.json", "utf8"));
    const reviewRecords = readReviewRecords(rawReviews);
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
