import { boundedIamResourceTypes, isIamResourceType } from "../iam/resourceTypes";
import { approvedResourceTypes } from "./approvedResourceTypes";

/**
 * Security category that owns a resource-type decision.
 */
export type ResourceTypeCategory =
    | "account"
    | "commercial"
    | "credential"
    | "iam"
    | "network"
    | "provisioning"
    | "reviewed";

/**
 * Final allow or permanent-deny decision for one classified resource type.
 */
export interface ResourceTypeDecision {
    /**
     * Security category that explains the decision.
     */
    readonly category: ResourceTypeCategory;
    /**
     * Whether the resource type is approved or permanently denied.
     */
    readonly decision: "allow" | "deny";
    /**
     * Stable human-readable reason for the decision.
     */
    readonly reason: string;
}

/**
 * Resource types implemented by language-host dynamic providers.
 */
const dynamicProviderResourceTypes: ReadonlySet<string> = new Set([
    "pulumi-nodejs:dynamic:Resource",
    "pulumi-python:dynamic:Resource",
]);

/**
 * IAM resource types supported by the bounded IAM policy.
 */
const boundedIamResourceTypeSet: ReadonlySet<string> = new Set(boundedIamResourceTypes);

/**
 * Resource types that always create or expose an agent-usable credential.
 */
export const credentialProducingResourceTypes = [
    "aws:amplify/webhook:Webhook",
    "aws:apigateway/apiKey:ApiKey",
    "aws:appsync/apiKey:ApiKey",
    "aws:codebuild/webhook:Webhook",
    "aws:codepipeline/webhook:Webhook",
    "aws:cognito/managedUserPoolClient:ManagedUserPoolClient",
    "aws:ec2/vpnConnection:VpnConnection",
    "aws:grafana/workspaceApiKey:WorkspaceApiKey",
    "aws:grafana/workspaceServiceAccountToken:WorkspaceServiceAccountToken",
    "aws:iam/accessKey:AccessKey",
    "aws:iam/serviceSpecificCredential:ServiceSpecificCredential",
    "aws:iam/userLoginProfile:UserLoginProfile",
    "aws:iot/certificate:Certificate",
    "aws:lightsail/bucketAccessKey:BucketAccessKey",
    "aws:lightsail/keyPair:KeyPair",
    "aws:wafv2/apiKey:ApiKey",
    "aws-native:apigateway:ApiKey",
    "aws-native:codepipeline:Webhook",
    "aws-native:ivs:StreamKey",
    "aws-native:location:ApiKey",
    "aws-native:route53globalresolver:AccessToken",
] as const;

/**
 * Set form of the credential-producing resource inventory.
 */
const credentialProducingResourceTypeSet: ReadonlySet<string> = new Set(credentialProducingResourceTypes);

/**
 * Whole provider modules that are permanently denied.
 */
const permanentlyDeniedModules: ReadonlyMap<string, Omit<ResourceTypeDecision, "decision">> = new Map([
    ["aws:account", { category: "account", reason: "AWS account administration is not permitted" }],
    ["aws:billing", { category: "account", reason: "AWS billing administration is not permitted" }],
    ["aws:budgets", { category: "account", reason: "AWS budget administration is not agent-manageable" }],
    ["aws:cloudcontrol", { category: "provisioning", reason: "Generic Cloud Control resources bypass type review" }],
    [
        "aws:cloudformation",
        { category: "provisioning", reason: "CloudFormation child resources are not visible to Policy" },
    ],
    ["aws:cloudtrail", { category: "account", reason: "CloudTrail audit infrastructure is not agent-manageable" }],
    ["aws:codebuild", { category: "provisioning", reason: "Build jobs create an indirect execution path" }],
    ["aws:codedeploy", { category: "provisioning", reason: "Deployment jobs create an indirect execution path" }],
    [
        "aws:codepipeline",
        { category: "provisioning", reason: "Deployment pipelines create an indirect execution path" },
    ],
    ["aws:config", { category: "account", reason: "AWS Config audit infrastructure is not agent-manageable" }],
    ["aws:controltower", { category: "account", reason: "Control Tower administration is not permitted" }],
    ["aws:datapipeline", { category: "provisioning", reason: "Data Pipeline creates an indirect execution path" }],
    ["aws:directconnect", { category: "network", reason: "Direct Connect can reach protected networks" }],
    [
        "aws:elasticbeanstalk",
        { category: "provisioning", reason: "Elastic Beanstalk provisions hidden CloudFormation stacks" },
    ],
    ["aws:guardduty", { category: "account", reason: "GuardDuty security infrastructure is not agent-manageable" }],
    ["aws:networkmanager", { category: "network", reason: "Network Manager can connect protected networks" }],
    ["aws:organizations", { category: "account", reason: "AWS Organizations administration is not permitted" }],
    ["aws:ram", { category: "network", reason: "AWS RAM sharing can expose sandbox resources or networks" }],
    ["aws:rolesanywhere", { category: "iam", reason: "IAM Roles Anywhere trust infrastructure is not permitted" }],
    ["aws:route53domains", { category: "commercial", reason: "Domain registration creates a commercial commitment" }],
    ["aws:savingsplans", { category: "commercial", reason: "Savings Plans create a long-term commercial commitment" }],
    ["aws:securityhub", { category: "account", reason: "Security Hub administration is not agent-manageable" }],
    [
        "aws:serverlessrepository",
        { category: "provisioning", reason: "Serverless Repository applications create hidden child resources" },
    ],
    [
        "aws:servicecatalog",
        { category: "provisioning", reason: "Service Catalog products create hidden child resources" },
    ],
    ["aws:sfn", { category: "provisioning", reason: "Step Functions can call AWS APIs outside resource validation" }],
    ["aws:shield", { category: "commercial", reason: "AWS Shield can create commercial commitments" }],
    ["aws:ssoadmin", { category: "account", reason: "IAM Identity Center administration is not permitted" }],
    ["aws:uxc", { category: "account", reason: "AWS account user-experience customization is not permitted" }],
    [
        "aws:vpclattice",
        { category: "network", reason: "VPC Lattice can connect or share sandbox services across VPCs" },
    ],
    ["aws:workmail", { category: "account", reason: "Amazon WorkMail administration is not permitted" }],
    ["aws-native:billing", { category: "account", reason: "AWS billing administration is not permitted" }],
    ["aws-native:budgets", { category: "account", reason: "AWS budget administration is not agent-manageable" }],
    [
        "aws-native:cloudformation",
        { category: "provisioning", reason: "CloudFormation child resources are not visible to Policy" },
    ],
    [
        "aws-native:cloudtrail",
        { category: "account", reason: "CloudTrail audit infrastructure is not agent-manageable" },
    ],
    ["aws-native:codebuild", { category: "provisioning", reason: "Build jobs create an indirect execution path" }],
    [
        "aws-native:codedeploy",
        { category: "provisioning", reason: "Deployment jobs create an indirect execution path" },
    ],
    [
        "aws-native:codepipeline",
        { category: "provisioning", reason: "Deployment pipelines create an indirect execution path" },
    ],
    ["aws-native:config", { category: "account", reason: "AWS Config audit infrastructure is not agent-manageable" }],
    ["aws-native:controltower", { category: "account", reason: "Control Tower administration is not permitted" }],
    [
        "aws-native:datapipeline",
        { category: "provisioning", reason: "Data Pipeline creates an indirect execution path" },
    ],
    ["aws-native:directconnect", { category: "network", reason: "Direct Connect can reach protected networks" }],
    [
        "aws-native:elasticbeanstalk",
        { category: "provisioning", reason: "Elastic Beanstalk provisions hidden CloudFormation stacks" },
    ],
    [
        "aws-native:guardduty",
        { category: "account", reason: "GuardDuty security infrastructure is not agent-manageable" },
    ],
    ["aws-native:networkmanager", { category: "network", reason: "Network Manager can connect protected networks" }],
    ["aws-native:organizations", { category: "account", reason: "AWS Organizations administration is not permitted" }],
    ["aws-native:proton", { category: "provisioning", reason: "Proton provisions indirect infrastructure templates" }],
    ["aws-native:ram", { category: "network", reason: "AWS RAM sharing can expose sandbox resources or networks" }],
    [
        "aws-native:rolesanywhere",
        { category: "iam", reason: "IAM Roles Anywhere trust infrastructure is not permitted" },
    ],
    [
        "aws-native:route53domains",
        { category: "commercial", reason: "Domain registration creates a commercial commitment" },
    ],
    [
        "aws-native:route53profiles",
        { category: "network", reason: "Route 53 Profiles share DNS and VPC associations across accounts" },
    ],
    [
        "aws-native:route53resolver",
        { category: "network", reason: "Route 53 Resolver can forward DNS queries to protected networks" },
    ],
    ["aws-native:securityhub", { category: "account", reason: "Security Hub administration is not agent-manageable" }],
    [
        "aws-native:servicecatalog",
        { category: "provisioning", reason: "Service Catalog products create hidden child resources" },
    ],
    ["aws-native:shield", { category: "commercial", reason: "AWS Shield can create commercial commitments" }],
    ["aws-native:sso", { category: "account", reason: "IAM Identity Center administration is not permitted" }],
    [
        "aws-native:stepfunctions",
        { category: "provisioning", reason: "Step Functions can call AWS APIs outside resource validation" },
    ],
    [
        "aws-native:vpclattice",
        { category: "network", reason: "VPC Lattice can connect or share sandbox services across VPCs" },
    ],
    ["awsx:cloudtrail", { category: "account", reason: "CloudTrail audit infrastructure is not agent-manageable" }],
]);

/**
 * SSM resource forms that execute commands or automation.
 */
const deniedSsmResourceTypes: ReadonlySet<string> = new Set([
    "aws:ssm/activation:Activation",
    "aws:ssm/association:Association",
    "aws:ssm/document:Document",
    "aws:ssm/maintenanceWindow:MaintenanceWindow",
    "aws:ssm/maintenanceWindowTarget:MaintenanceWindowTarget",
    "aws:ssm/maintenanceWindowTask:MaintenanceWindowTask",
    "aws:ssm/quicksetupConfigurationManager:QuicksetupConfigurationManager",
    "aws-native:ssm:Association",
    "aws-native:ssm:Document",
    "aws-native:ssm:MaintenanceWindow",
    "aws-native:ssm:MaintenanceWindowTarget",
    "aws-native:ssm:MaintenanceWindowTask",
]);

/**
 * Commercial commitment resource forms outside whole denied modules.
 */
const deniedCommercialResourceTypes: ReadonlySet<string> = new Set([
    "aws:athena/capacityReservation:CapacityReservation",
    "aws:ec2/capacityBlockReservation:CapacityBlockReservation",
    "aws:ec2/capacityReservation:CapacityReservation",
    "aws:ec2/dedicatedHost:DedicatedHost",
    "aws:elasticache/reservedCacheNode:ReservedCacheNode",
    "aws:rds/reservedInstance:ReservedInstance",
    "aws-native:ec2:CapacityReservation",
    "aws-native:ec2:CapacityReservationFleet",
    "aws-native:ec2:Host",
]);

/**
 * Returns the provider module key used by whole-module permanent denials.
 */
function getServiceModule(resourceType: string): string | undefined {
    const [packageName, moduleName] = resourceType.split(":");
    if (!packageName || !moduleName) {
        return undefined;
    }
    const serviceName = packageName === "aws" ? moduleName.split("/")[0] : moduleName;
    return `${packageName}:${serviceName}`;
}

/**
 * Returns whether a resource creates protected network connectivity or cross-account sharing.
 */
function isDeniedNetworkResource(resourceType: string): boolean {
    if (
        resourceType.startsWith("aws:ec2transitgateway/") ||
        resourceType.startsWith("aws:ec2clientvpn/") ||
        resourceType.startsWith("aws:vpc/routeServer") ||
        resourceType.startsWith("aws:route53/resolver") ||
        resourceType.startsWith("aws:route53/profiles") ||
        resourceType === "aws:vpc/endpointServicePrivateDnsVerification:EndpointServicePrivateDnsVerification" ||
        resourceType === "aws:ec2/vpcIpamOrganizationAdminAccount:VpcIpamOrganizationAdminAccount"
    ) {
        return true;
    }
    if (resourceType.startsWith("aws:ec2/")) {
        return /\/(customerGateway|localGateway|peeringConnectionOptions|vpcEndpointConnectionAccepter|vpcEndpointService|vpcPeeringConnection|vpcPeeringConnectionAccepter|vpn)/.test(
            resourceType,
        );
    }
    if (resourceType.startsWith("aws-native:ec2:")) {
        return /(CustomerGateway|LocalGateway|RouteServer|TransitGateway|VerifiedAccess|VpcEndpointService|VpcPeering|Vpn)/i.test(
            resourceType,
        );
    }
    return (
        resourceType === "aws:globalaccelerator/crossAccountAttachment:CrossAccountAttachment" ||
        resourceType === "aws-native:globalaccelerator:CrossAccountAttachment"
    );
}

/**
 * Returns whether a resource enables Bedrock or DevOps agent tool execution.
 */
function isDeniedBedrockAgentResource(resourceType: string): boolean {
    if (resourceType.startsWith("aws:bedrock/")) {
        return /:bedrock\/(agent|agentcore)/.test(resourceType);
    }
    if (resourceType.startsWith("aws-native:bedrockagentcore:") || resourceType.startsWith("aws-native:devopsagent:")) {
        return true;
    }
    return (
        resourceType.startsWith("aws-native:bedrock:") &&
        /:(Agent|AgentAlias|DataSource|Flow|FlowAlias|FlowVersion|KnowledgeBase)/.test(resourceType)
    );
}

/**
 * Returns whether a resource type is permanently denied by sandbox policy.
 */
function getPermanentDenial(resourceType: string): ResourceTypeDecision | undefined {
    if (dynamicProviderResourceTypes.has(resourceType)) {
        return {
            category: "provisioning",
            decision: "deny",
            reason: "Dynamic providers execute unreviewed provider code",
        };
    }
    if (credentialProducingResourceTypeSet.has(resourceType)) {
        return {
            category: "credential",
            decision: "deny",
            reason: "The resource creates or exposes agent-usable credentials",
        };
    }
    if (isIamResourceType(resourceType) && !boundedIamResourceTypeSet.has(resourceType)) {
        return {
            category: "iam",
            decision: "deny",
            reason: "The bounded IAM policy does not support this IAM resource type",
        };
    }

    const moduleDecision = permanentlyDeniedModules.get(getServiceModule(resourceType) ?? "");
    if (moduleDecision) {
        return { ...moduleDecision, decision: "deny" };
    }
    if (deniedSsmResourceTypes.has(resourceType)) {
        return {
            category: "provisioning",
            decision: "deny",
            reason: "The SSM resource can execute commands or automation",
        };
    }
    if (deniedCommercialResourceTypes.has(resourceType)) {
        return {
            category: "commercial",
            decision: "deny",
            reason: "The resource creates a commercial or reserved-capacity commitment",
        };
    }
    if (isDeniedNetworkResource(resourceType)) {
        return {
            category: "network",
            decision: "deny",
            reason: "The resource can connect the sandbox to protected networks",
        };
    }
    if (isDeniedBedrockAgentResource(resourceType)) {
        return {
            category: "provisioning",
            decision: "deny",
            reason: "The resource can invoke tools or AWS actions outside normal validation",
        };
    }
    return undefined;
}

/**
 * Returns the final decision for a resource token, or `undefined` when the token is unreviewed.
 */
export function getResourceTypeDecision(resourceType: string): ResourceTypeDecision | undefined {
    const permanentDenial = getPermanentDenial(resourceType);
    if (permanentDenial) {
        return permanentDenial;
    }

    if (Object.hasOwn(approvedResourceTypes, resourceType)) {
        const review = approvedResourceTypes[resourceType];
        if (review) {
            return {
                category: isIamResourceType(resourceType) ? "iam" : "reviewed",
                decision: "allow",
                reason: review.reason,
            };
        }
    }

    return undefined;
}
