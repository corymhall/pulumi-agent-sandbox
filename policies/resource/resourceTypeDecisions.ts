import { boundedIamResourceTypes, isIamResourceType } from "../iam/resourceTypes";
import { deferredServiceNameSet } from "./deferredServiceNames";
import { deniedServiceNameSet } from "./deniedServiceNames";
import { reviewedResourceTypeSet } from "./reviewedResourceTypes";

/**
 * Security category that owns a resource-type decision.
 */
export type ResourceTypeCategory =
    | "account"
    | "commercial"
    | "credential"
    | "deferred"
    | "iam"
    | "network"
    | "provisioning"
    | "reviewed"
    | "service";

/**
 * Final allow or deny decision for one reviewed resource type.
 */
export interface ResourceTypeDecision {
    /**
     * Security category that explains the decision.
     */
    readonly category: ResourceTypeCategory;
    /**
     * Whether the resource type can pass the coarse resource gate.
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
 * Whole provider modules that are always denied.
 */
const deniedServiceModules: ReadonlyMap<string, Omit<ResourceTypeDecision, "decision">> = new Map([
    ["aws:account", { category: "account", reason: "AWS account administration is not permitted" }],
    ["aws:auditmanager", { category: "service", reason: "AWS Audit Manager is not an approved sandbox service" }],
    ["aws:billing", { category: "account", reason: "AWS billing administration is not permitted" }],
    ["aws:budgets", { category: "account", reason: "AWS budget administration is not agent-manageable" }],
    ["aws:chatbot", { category: "service", reason: "AWS Chatbot is not an approved sandbox service" }],
    ["aws:chime", { category: "service", reason: "Amazon Chime is not an approved sandbox service" }],
    ["aws:cloud9", { category: "service", reason: "AWS Cloud9 is not an approved sandbox service" }],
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
    ["aws:controltower", { category: "account", reason: "Control Tower administration is not permitted" }],
    ["aws:datapipeline", { category: "provisioning", reason: "Data Pipeline creates an indirect execution path" }],
    ["aws:directconnect", { category: "network", reason: "Direct Connect can reach protected networks" }],
    ["aws:networkmanager", { category: "network", reason: "Network Manager can connect protected networks" }],
    ["aws:organizations", { category: "account", reason: "AWS Organizations administration is not permitted" }],
    ["aws:ram", { category: "network", reason: "AWS RAM sharing can expose sandbox resources or networks" }],
    ["aws:route53domains", { category: "commercial", reason: "Domain registration creates a commercial commitment" }],
    ["aws:savingsplans", { category: "commercial", reason: "Savings Plans create a long-term commercial commitment" }],
    ["aws:shield", { category: "commercial", reason: "AWS Shield can create commercial commitments" }],
    [
        "aws:serverlessrepository",
        { category: "provisioning", reason: "Serverless Repository applications create hidden child resources" },
    ],
    [
        "aws:servicecatalog",
        { category: "provisioning", reason: "Service Catalog products create hidden child resources" },
    ],
    ["aws:sfn", { category: "provisioning", reason: "Step Functions can call AWS APIs outside resource validation" }],
    ["aws:ssoadmin", { category: "account", reason: "IAM Identity Center administration is not permitted" }],
    ["aws:transcribe", { category: "service", reason: "Amazon Transcribe is not an approved sandbox service" }],
    ["aws:transfer", { category: "provisioning", reason: "AWS Transfer can expose data and execute workflows" }],
    ["aws:uxc", { category: "account", reason: "AWS account user-experience customization is not permitted" }],
    ["aws:workmail", { category: "account", reason: "Amazon WorkMail administration is not permitted" }],
    ["aws:workspaces", { category: "commercial", reason: "Amazon WorkSpaces is not an approved sandbox service" }],
    [
        "aws:workspacesweb",
        { category: "commercial", reason: "Amazon WorkSpaces Web is not an approved sandbox service" },
    ],
    [
        "aws-native:auditmanager",
        { category: "service", reason: "AWS Audit Manager is not an approved sandbox service" },
    ],
    ["aws-native:billing", { category: "account", reason: "AWS billing administration is not permitted" }],
    ["aws-native:budgets", { category: "account", reason: "AWS budget administration is not agent-manageable" }],
    ["aws-native:chatbot", { category: "service", reason: "AWS Chatbot is not an approved sandbox service" }],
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
    ["aws-native:controltower", { category: "account", reason: "Control Tower administration is not permitted" }],
    [
        "aws-native:datapipeline",
        { category: "provisioning", reason: "Data Pipeline creates an indirect execution path" },
    ],
    ["aws-native:directconnect", { category: "network", reason: "Direct Connect can reach protected networks" }],
    ["aws-native:networkmanager", { category: "network", reason: "Network Manager can connect protected networks" }],
    ["aws-native:organizations", { category: "account", reason: "AWS Organizations administration is not permitted" }],
    ["aws-native:ram", { category: "network", reason: "AWS RAM sharing can expose sandbox resources or networks" }],
    [
        "aws-native:route53domains",
        { category: "commercial", reason: "Domain registration creates a commercial commitment" },
    ],
    ["aws-native:shield", { category: "commercial", reason: "AWS Shield can create commercial commitments" }],
    [
        "aws-native:servicecatalog",
        { category: "provisioning", reason: "Service Catalog products create hidden child resources" },
    ],
    ["aws-native:sso", { category: "account", reason: "IAM Identity Center administration is not permitted" }],
    ["aws-native:transcribe", { category: "service", reason: "Amazon Transcribe is not an approved sandbox service" }],
    ["aws-native:transfer", { category: "provisioning", reason: "AWS Transfer can expose data and execute workflows" }],
    [
        "aws-native:workspaces",
        { category: "commercial", reason: "Amazon WorkSpaces is not an approved sandbox service" },
    ],
    [
        "aws-native:workspacesweb",
        { category: "commercial", reason: "Amazon WorkSpaces Web is not an approved sandbox service" },
    ],
    [
        "aws-native:stepfunctions",
        { category: "provisioning", reason: "Step Functions can call AWS APIs outside resource validation" },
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
    "aws:shield/protection:Protection",
    "aws:shield/subscription:Subscription",
]);

/**
 * Route 53 resource forms retained for basic public or private hosted zones and DNS records.
 */
const allowedRoute53ResourceTypes: ReadonlySet<string> = new Set([
    "aws:route53/record:Record",
    "aws:route53/zone:Zone",
    "aws-native:route53:HostedZone",
]);

/**
 * Returns the provider module key used by whole-module decisions.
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
 * Returns the provider-independent AWS service module name for a resource token.
 */
function getServiceName(resourceType: string): string | undefined {
    return getServiceModule(resourceType)?.split(":", 2)[1];
}

/**
 * Returns whether a resource creates protected network connectivity.
 */
function isDeniedNetworkResource(resourceType: string): boolean {
    if (
        resourceType.startsWith("aws:ec2transitgateway/") ||
        resourceType.startsWith("aws:ec2clientvpn/") ||
        resourceType.startsWith("aws:vpc/routeServer")
    ) {
        return true;
    }
    if (resourceType.startsWith("aws:ec2/")) {
        return /\/(customerGateway|localGateway|vpcEndpointConnectionAccepter|vpcEndpointService|vpcPeeringConnection|vpcPeeringConnectionAccepter|vpn)/.test(
            resourceType,
        );
    }
    if (resourceType.startsWith("aws-native:ec2:")) {
        return /(CustomerGateway|LocalGateway|RouteServer|TransitGateway|VpcEndpointService|VpcPeering|Vpn)/i.test(
            resourceType,
        );
    }
    return (
        resourceType === "aws:globalaccelerator/crossAccountAttachment:CrossAccountAttachment" ||
        resourceType === "aws-native:globalaccelerator:CrossAccountAttachment"
    );
}

/**
 * Returns whether a resource enables Bedrock agent or tool execution.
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
 * Returns the final decision for a resource token, or `undefined` when the token has not been reviewed.
 */
export function getResourceTypeDecision(resourceType: string): ResourceTypeDecision | undefined {
    if (dynamicProviderResourceTypes.has(resourceType)) {
        return {
            category: "provisioning",
            decision: "deny",
            reason: "Dynamic providers execute unreviewed provider code",
        };
    }
    if (!reviewedResourceTypeSet.has(resourceType)) {
        return undefined;
    }
    const serviceName = getServiceName(resourceType);
    if (serviceName && deferredServiceNameSet.has(serviceName)) {
        return {
            category: "deferred",
            decision: "deny",
            reason: "The AWS service requires service-specific controls before it can be permitted",
        };
    }
    if (serviceName && deniedServiceNameSet.has(serviceName)) {
        return {
            category: "service",
            decision: "deny",
            reason: "The specialized AWS service is outside the approved application-development baseline",
        };
    }
    if (credentialProducingResourceTypeSet.has(resourceType)) {
        return {
            category: "credential",
            decision: "deny",
            reason: "The resource creates or exposes agent-usable credentials",
        };
    }
    if (isIamResourceType(resourceType)) {
        return boundedIamResourceTypeSet.has(resourceType)
            ? { category: "iam", decision: "allow", reason: "The bounded IAM policy validates this resource type" }
            : {
                  category: "iam",
                  decision: "deny",
                  reason: "The bounded IAM policy does not support this IAM resource type",
              };
    }

    const moduleDecision = deniedServiceModules.get(getServiceModule(resourceType) ?? "");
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
    if (serviceName === "route53" && !allowedRoute53ResourceTypes.has(resourceType)) {
        return {
            category: "network",
            decision: "deny",
            reason: "Only basic Route 53 hosted zones and individual DNS records are permitted",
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
    return { category: "reviewed", decision: "allow", reason: "The resource type passed coarse admission review" };
}
