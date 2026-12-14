import { strict as assert } from "node:assert";
import { test } from "node:test";

import { resourceValidationArgs } from "../testing/resourceValidation";
import { approvedResourceTypes } from "./approvedResourceTypes";
import { credentialProducingResourceTypes, getResourceTypeDecision } from "./resourceTypeDecisions";
import { restrictResourceTypes } from "./restrictResourceTypes";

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

void test("EXEC-003 permits explicitly reviewed starter resource types across packages", async () => {
    for (const resourceType of [
        "aws:s3/bucket:Bucket",
        "aws-native:s3:Bucket",
        "awsx:ec2:Vpc",
        "aws:iam/role:Role",
        "aws-native:iam:Role",
        "aws:lambda/function:Function",
        "aws-native:ecs:Service",
        "awsx:lb:ApplicationLoadBalancer",
        "aws:wafv2/webAcl:WebAcl",
        "aws:dynamodb/table:Table",
        "aws:cloudfront/originRequestPolicy:OriginRequestPolicy",
        "aws-native:cloudfront:OriginRequestPolicy",
    ]) {
        assert.deepEqual(await violations(resourceType), [], resourceType);
    }
});

void test("EXEC-003 permits root stack and provider resources", async () => {
    assert.deepEqual(await violations("pulumi:pulumi:Stack"), []);
    assert.deepEqual(await violations("pulumi:providers:aws"), []);
    assert.deepEqual(await violations("pulumi:providers:aws-native"), []);
});

void test("EXEC-003 fails closed with a review request for unreviewed and long-tail resource types", async () => {
    for (const resourceType of [
        "aws:future/newResource:NewResource",
        "aws:cognito/userPool:UserPool",
        "aws:dms/s3Endpoint:S3Endpoint",
        "aws:mq/broker:Broker",
        "aws:rds/instance:Instance",
        "aws:redshiftserverless/workgroup:Workgroup",
        "aws:inspector2/enabler:Enabler",
        "toString",
    ]) {
        const result = await violations(resourceType);
        assert.equal(result.length, 1, resourceType);
        assert.match(result.join("\n"), /has not been reviewed yet/);
        assert.match(result.join("\n"), /ask the user to review/i);
    }
});

void test("EXEC-003 permanently denies dynamic and credential-producing resource types", async () => {
    for (const resourceType of [
        "pulumi-nodejs:dynamic:Resource",
        "pulumi-python:dynamic:Resource",
        ...credentialProducingResourceTypes,
    ]) {
        const result = await violations(resourceType);
        assert.equal(result.length, 1, resourceType);
        assert.match(result.join("\n"), /is permanently denied/);
    }
});

void test("EXEC-003 permanently denies unsupported IAM and account administration", async () => {
    for (const resourceType of [
        "aws:iam/user:User",
        "aws:organizations/organization:Organization",
        "aws-native:organizations:Organization",
        "aws:account/alternateContact:AlternateContact",
        "aws-native:billing:BillingView",
        "aws:cloudtrail/trail:Trail",
        "awsx:cloudtrail:CloudTrail",
        "aws:config/configurationRecorder:ConfigurationRecorder",
        "aws-native:config:ConfigurationRecorder",
        "aws:guardduty/detector:Detector",
        "aws-native:guardduty:Detector",
        "aws:rolesanywhere/trustAnchor:TrustAnchor",
        "aws-native:rolesanywhere:TrustAnchor",
        "aws:securityhub/account:Account",
        "aws-native:securityhub:Hub",
    ]) {
        const result = await violations(resourceType);
        assert.equal(result.length, 1, resourceType);
        assert.match(result.join("\n"), /is permanently denied/);
    }
});

void test("EXEC-003 permanently denies indirect provisioning, commercial commitments, and protected networks", async () => {
    for (const resourceType of [
        "aws:cloudformation/stack:Stack",
        "aws-native:cloudformation:Stack",
        "aws:elasticbeanstalk/environment:Environment",
        "aws-native:elasticbeanstalk:Environment",
        "aws-native:proton:EnvironmentTemplate",
        "aws:servicecatalog/provisionedProduct:ProvisionedProduct",
        "aws:ssm/document:Document",
        "aws:codebuild/project:Project",
        "aws:sfn/stateMachine:StateMachine",
        "aws:bedrock/agentAgent:AgentAgent",
        "aws-native:bedrockagentcore:Harness",
        "aws-native:devopsagent:AgentSpace",
        "aws:directconnect/connection:Connection",
        "aws:ec2/localGatewayRoute:LocalGatewayRoute",
        "aws:ec2/peeringConnectionOptions:PeeringConnectionOptions",
        "aws:ec2/vpcEndpointConnectionAccepter:VpcEndpointConnectionAccepter",
        "aws:ec2/vpcEndpointService:VpcEndpointService",
        "aws:ec2/vpcPeeringConnection:VpcPeeringConnection",
        "aws:ec2/vpcIpamOrganizationAdminAccount:VpcIpamOrganizationAdminAccount",
        "aws:vpc/endpointServicePrivateDnsVerification:EndpointServicePrivateDnsVerification",
        "aws:globalaccelerator/crossAccountAttachment:CrossAccountAttachment",
        "aws-native:ec2:LocalGatewayRoute",
        "aws-native:ec2:VerifiedAccessInstance",
        "aws-native:ec2:VPNConnection",
        "aws-native:ec2:VpcEndpointService",
        "aws-native:globalaccelerator:CrossAccountAttachment",
        "aws:ram/resourceShare:ResourceShare",
        "aws:vpclattice/service:Service",
        "aws-native:vpclattice:Service",
        "aws:route53/resolverEndpoint:ResolverEndpoint",
        "aws-native:route53resolver:ResolverEndpoint",
        "aws-native:route53profiles:Profile",
        "aws:rds/reservedInstance:ReservedInstance",
        "aws:ec2/dedicatedHost:DedicatedHost",
        "aws-native:ec2:Host",
        "aws-native:ec2:CapacityReservation",
        "aws-native:ec2:CapacityReservationFleet",
        "aws:savingsplans/savingsPlan:SavingsPlan",
        "aws:shield/protection:Protection",
    ]) {
        const result = await violations(resourceType);
        assert.equal(result.length, 1, resourceType);
        assert.match(result.join("\n"), /is permanently denied/);
    }
});

void test("EXEC-003 allowlist metadata matches decision invariants", async () => {
    const entries = Object.entries(approvedResourceTypes);
    assert.ok(entries.length > 0);
    for (const [resourceType, review] of entries) {
        assert.ok(review.reason.trim().length > 0, resourceType);
        if (review.status === "allow") {
            assert.deepEqual(review.requiredPolicies, [], resourceType);
        } else {
            assert.ok(review.requiredPolicies.length > 0, resourceType);
        }
        const decision = getResourceTypeDecision(resourceType);
        assert.equal(decision?.decision, "allow", resourceType);
        assert.deepEqual(await violations(resourceType), [], resourceType);
    }
});
