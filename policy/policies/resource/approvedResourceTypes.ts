/**
 * Review disposition for an explicitly allowlisted managed resource type.
 */
export type ApprovedResourceStatus = "allow" | "allow-with-controls";

/**
 * Source-controlled review metadata for one allowlisted resource type.
 */
export interface ApprovedResourceReview {
    /**
     * Whether the type passes coarse admission alone or relies on property/stack controls.
     */
    readonly status: ApprovedResourceStatus;
    /**
     * Concise review rationale explaining why the resource type is permitted.
     */
    readonly reason: string;
    /**
     * Policy rule IDs that enforce required property or stack controls for this type.
     */
    readonly requiredPolicies: readonly string[];
}

/**
 * Helper to build a reviewed entry requiring no extra property/stack controls.
 */
function allow(reason: string): ApprovedResourceReview {
    return { status: "allow", reason, requiredPolicies: [] };
}

/**
 * Helper to build a reviewed entry backed by property or stack validation policies.
 */
function allowWithControls(reason: string, requiredPolicies: readonly string[]): ApprovedResourceReview {
    return { status: "allow-with-controls", reason, requiredPolicies };
}

/**
 * Explicit allowlist of reviewed AWS, AWS Native, and AWSX resource types permitted by `EXEC-003`.
 *
 * Resource types absent from this map and not permanently denied fail closed as unreviewed so an
 * agent stops and asks the user to review and allowlist them before provisioning.
 */
export const approvedResourceTypes: Readonly<Record<string, ApprovedResourceReview>> = {
    // IAM (bounded IAM and same-stack role attachments)
    "aws:iam/instanceProfile:InstanceProfile": allowWithControls(
        "Instance profiles must follow bounded IAM naming when configured and reference a same-stack role.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws:iam/policy:Policy": allowWithControls("Managed IAM policies are scoped by bounded IAM validation.", [
        "IAM-002",
    ]),
    "aws:iam/role:Role": allowWithControls(
        "IAM roles require the trusted permissions boundary and restricted service trust.",
        ["IAM-002", "IAM-012"],
    ),
    "aws:iam/rolePoliciesExclusive:RolePoliciesExclusive": allowWithControls(
        "Exclusive inline policy bindings must target a same-stack bounded IAM role.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws:iam/rolePolicy:RolePolicy": allowWithControls(
        "Inline role policies must target a same-stack bounded IAM role.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws:iam/rolePolicyAttachment:RolePolicyAttachment": allowWithControls(
        "Policy attachments must target a same-stack bounded IAM role.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws:iam/rolePolicyAttachmentsExclusive:RolePolicyAttachmentsExclusive": allowWithControls(
        "Exclusive policy attachment bindings must target a same-stack bounded IAM role.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws-native:iam:InstanceProfile": allowWithControls(
        "Instance profiles must follow bounded IAM naming when configured and reference same-stack roles.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws-native:iam:ManagedPolicy": allowWithControls(
        "AWS Native managed policies cannot target users or groups and must target same-stack roles.",
        ["IAM-002", "ESCAPE-011"],
    ),
    "aws-native:iam:Role": allowWithControls(
        "AWS Native IAM roles require the trusted permissions boundary and restricted service trust.",
        ["IAM-002", "IAM-012"],
    ),
    "aws-native:iam:RolePolicy": allowWithControls(
        "AWS Native inline role policies must target a same-stack bounded IAM role.",
        ["IAM-002", "ESCAPE-011"],
    ),

    // S3
    "aws:s3/bucket:Bucket": allowWithControls(
        "S3 buckets are allowed; inline policies and replication roles are checked.",
        ["IAM-017", "ESCAPE-011"],
    ),
    "aws:s3/bucketV2:BucketV2": allowWithControls(
        "S3 v2 buckets are allowed; inline policies and replication roles are checked.",
        ["IAM-017", "ESCAPE-011"],
    ),
    "aws:s3/bucketObject:BucketObject": allow("S3 objects hold test data in sandbox buckets."),
    "aws:s3/bucketObjectv2:BucketObjectv2": allow("S3 v2 objects hold test data in sandbox buckets."),
    "aws:s3/bucketPublicAccessBlock:BucketPublicAccessBlock": allow("Configures S3 public access blocks."),
    "aws:s3/bucketVersioning:BucketVersioning": allow("Configures S3 bucket versioning."),
    "aws:s3/bucketVersioningV2:BucketVersioningV2": allow("Configures S3 v2 bucket versioning."),
    "aws:s3/bucketServerSideEncryptionConfiguration:BucketServerSideEncryptionConfiguration": allow(
        "Configures S3 bucket encryption.",
    ),
    "aws:s3/bucketServerSideEncryptionConfigurationV2:BucketServerSideEncryptionConfigurationV2": allow(
        "Configures S3 v2 bucket encryption.",
    ),
    "aws:s3/bucketLifecycleConfiguration:BucketLifecycleConfiguration": allow("Configures S3 object lifecycle rules."),
    "aws:s3/bucketLifecycleConfigurationV2:BucketLifecycleConfigurationV2": allow(
        "Configures S3 v2 object lifecycle rules.",
    ),
    "aws:s3/bucketNotification:BucketNotification": allow(
        "Configures bucket event notifications; Lambda invocation permissions are governed by INTEGRATION-001.",
    ),
    "aws:s3/bucketOwnershipControls:BucketOwnershipControls": allow("Configures S3 object ownership controls."),
    "aws:s3/bucketPolicy:BucketPolicy": allowWithControls(
        "S3 bucket policies are checked for unsupported principal grants.",
        ["IAM-017"],
    ),
    "aws-native:s3:Bucket": allowWithControls(
        "AWS Native S3 buckets are allowed; replication and annotation roles are checked.",
        ["ESCAPE-011"],
    ),
    "aws-native:s3:BucketPolicy": allowWithControls(
        "AWS Native S3 bucket policies are checked for unsupported principal grants.",
        ["IAM-017"],
    ),

    // VPC and EC2 networking
    "aws:ec2/vpc:Vpc": allow("Sandbox VPC networking is permitted within the isolated account."),
    "aws:ec2/subnet:Subnet": allow("Subnets belong to sandbox VPCs."),
    "aws:ec2/internetGateway:InternetGateway": allow("Internet gateways provide accepted sandbox Internet egress."),
    "aws:ec2/routeTable:RouteTable": allow("Route tables configure routing within sandbox VPCs."),
    "aws:ec2/route:Route": allow("Routes configure paths within sandbox VPCs."),
    "aws:ec2/routeTableAssociation:RouteTableAssociation": allow("Associates route tables with sandbox subnets."),
    "aws:ec2/eip:Eip": allow("Elastic IPs support NAT gateways and sandbox ingress."),
    "aws:ec2/natGateway:NatGateway": allow("NAT gateways provide outbound Internet access for private subnets."),
    "aws:ec2/natGatewayEipAssociation:NatGatewayEipAssociation": allow("Associates Elastic IPs with NAT gateways."),
    "aws:ec2/securityGroup:SecurityGroup": allow("Security groups control VPC traffic inside the sandbox."),
    "aws:ec2/securityGroupRule:SecurityGroupRule": allow("Security group rules configure sandbox firewall rules."),
    "aws:vpc/securityGroupIngressRule:SecurityGroupIngressRule": allow("Configures standalone VPC ingress rules."),
    "aws:vpc/securityGroupEgressRule:SecurityGroupEgressRule": allow("Configures standalone VPC egress rules."),
    "aws-native:ec2:Vpc": allow("AWS Native VPC networking is permitted within the isolated account."),
    "aws-native:ec2:Subnet": allow("AWS Native subnets belong to sandbox VPCs."),
    "aws-native:ec2:InternetGateway": allow("AWS Native Internet gateways provide accepted Internet egress."),
    "aws-native:ec2:VpcGatewayAttachment": allow("Attaches gateways to AWS Native VPCs."),
    "aws-native:ec2:RouteTable": allow("AWS Native route tables configure routing within sandbox VPCs."),
    "aws-native:ec2:Route": allow("AWS Native routes configure paths within sandbox VPCs."),
    "aws-native:ec2:SubnetRouteTableAssociation": allow("Associates AWS Native route tables with subnets."),
    "aws-native:ec2:Eip": allow("AWS Native Elastic IPs support NAT gateways and sandbox ingress."),
    "aws-native:ec2:NatGateway": allow("AWS Native NAT gateways provide outbound Internet access."),
    "aws-native:ec2:SecurityGroup": allow("AWS Native security groups control VPC traffic."),
    "aws-native:ec2:SecurityGroupIngress": allow("Configures AWS Native security group ingress rules."),
    "aws-native:ec2:SecurityGroupEgress": allow("Configures AWS Native security group egress rules."),
    "awsx:ec2:Vpc": allow("AWSX VPC component; child VPC resources are validated individually."),
    "awsx:ec2:DefaultVpc": allow("AWSX default VPC lookup component."),

    // EC2 compute
    "aws:ec2/instance:Instance": allowWithControls(
        "EC2 instance-profile inputs must resolve to a same-stack bounded role and password retrieval is blocked.",
        ["ESCAPE-011", "CRED-006"],
    ),
    "aws:ec2/launchConfiguration:LaunchConfiguration": allowWithControls(
        "Launch configuration instance profiles must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws:ec2/launchTemplate:LaunchTemplate": allowWithControls(
        "Launch template instance profiles must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws:ec2/spotInstanceRequest:SpotInstanceRequest": allowWithControls(
        "Spot instance-profile inputs must resolve to a same-stack bounded role and password retrieval is blocked.",
        ["ESCAPE-011", "CRED-006"],
    ),
    "aws:ec2/spotFleetRequest:SpotFleetRequest": allowWithControls(
        "Spot fleet instance-profile inputs must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws:ec2/keyPair:KeyPair": allow("Accepts caller-supplied SSH public key material."),
    "aws-native:ec2:Instance": allowWithControls(
        "AWS Native EC2 instance-profile inputs must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws-native:autoscaling:LaunchConfiguration": allowWithControls(
        "AWS Native launch configuration instance profiles must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws-native:ec2:LaunchTemplate": allowWithControls(
        "AWS Native launch template instance profiles must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws-native:ec2:SpotFleet": allowWithControls(
        "AWS Native Spot Fleet instance-profile inputs must resolve to a same-stack bounded role.",
        ["ESCAPE-011"],
    ),
    "aws-native:ec2:KeyPair": allowWithControls(
        "AWS Native EC2 key pairs must supply publicKeyMaterial instead of generating private key material.",
        ["CRED-006"],
    ),

    // Lambda
    "aws:lambda/function:Function": allowWithControls(
        "Lambda execution roles must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws:lambda/alias:Alias": allow("Lambda aliases route invocations between function versions."),
    "aws:lambda/permission:Permission": allowWithControls(
        "Lambda resource permissions are restricted to bounded supported service integrations.",
        ["IAM-017", "INTEGRATION-001", "INTEGRATION-002"],
    ),
    "aws:lambda/functionUrl:FunctionUrl": allow("Lambda function URLs fall under accepted public workload ingress."),
    "aws:lambda/eventSourceMapping:EventSourceMapping": allow(
        "Connects event sources such as SQS or DynamoDB streams to Lambda functions.",
    ),
    "aws-native:lambda:Function": allowWithControls(
        "AWS Native Lambda execution roles must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws-native:lambda:Version": allow("Publishes immutable AWS Native Lambda function versions."),
    "aws-native:lambda:Alias": allow("AWS Native Lambda aliases route invocations between function versions."),
    "aws-native:lambda:Permission": allowWithControls(
        "AWS Native Lambda permissions are restricted to bounded supported service integrations.",
        ["IAM-017", "INTEGRATION-001", "INTEGRATION-002"],
    ),
    "aws-native:lambda:Url": allow("AWS Native Lambda URLs fall under accepted public workload ingress."),
    "aws-native:lambda:EventSourceMapping": allow("Connects event sources to AWS Native Lambda functions."),

    // ECS
    "aws:ecs/cluster:Cluster": allow("ECS clusters organize sandbox container workloads."),
    "aws:ecs/service:Service": allowWithControls(
        "ECS service IAM roles must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws:ecs/taskDefinition:TaskDefinition": allowWithControls(
        "ECS task and execution roles must reference same-stack bounded IAM roles.",
        ["ESCAPE-011"],
    ),
    "aws:ecs/capacityProvider:CapacityProvider": allowWithControls(
        "ECS capacity provider managed-instance roles and profiles must reference same-stack bounded IAM resources.",
        ["ESCAPE-011"],
    ),
    "aws:ecs/clusterCapacityProviders:ClusterCapacityProviders": allow(
        "Associates capacity providers with an ECS cluster.",
    ),
    "aws-native:ecs:Cluster": allow("AWS Native ECS clusters organize sandbox container workloads."),
    "aws-native:ecs:Service": allowWithControls(
        "AWS Native ECS service IAM roles must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws-native:ecs:TaskDefinition": allowWithControls(
        "AWS Native ECS task and execution roles must reference same-stack bounded IAM roles.",
        ["ESCAPE-011"],
    ),
    "aws-native:ecs:CapacityProvider": allowWithControls(
        "AWS Native ECS capacity provider managed-instance roles and profiles must reference same-stack bounded IAM resources.",
        ["ESCAPE-011"],
    ),
    "aws-native:ecs:ClusterCapacityProviderAssociations": allow(
        "Associates capacity providers with an AWS Native ECS cluster.",
    ),
    "awsx:ecs:FargateService": allow("AWSX ECS Fargate service component; child resources are validated individually."),
    "awsx:ecs:FargateTaskDefinition": allow(
        "AWSX ECS Fargate task definition component; child resources are validated individually.",
    ),
    "awsx:ecs:EC2Service": allow("AWSX ECS EC2 service component; child resources are validated individually."),
    "awsx:ecs:EC2TaskDefinition": allow(
        "AWSX ECS EC2 task definition component; child resources are validated individually.",
    ),

    // ALB / ELBv2
    "aws:lb/loadBalancer:LoadBalancer": allow("Load balancers fall under accepted sandbox ingress."),
    "aws:lb/targetGroup:TargetGroup": allow("Configures load balancer target groups."),
    "aws:lb/listener:Listener": allow("Configures load balancer listeners."),
    "aws:lb/listenerRule:ListenerRule": allow("Configures load balancer listener routing rules."),
    "aws:lb/targetGroupAttachment:TargetGroupAttachment": allow("Registers targets in a load balancer target group."),
    "aws:alb/loadBalancer:LoadBalancer": allow("Application load balancers fall under accepted sandbox ingress."),
    "aws:alb/targetGroup:TargetGroup": allow("Configures ALB target groups."),
    "aws:alb/listener:Listener": allow("Configures ALB listeners."),
    "aws:alb/listenerRule:ListenerRule": allow("Configures ALB listener routing rules."),
    "aws:alb/targetGroupAttachment:TargetGroupAttachment": allow("Registers targets in an ALB target group."),
    "aws-native:elasticloadbalancingv2:LoadBalancer": allow(
        "AWS Native load balancers fall under accepted sandbox ingress.",
    ),
    "aws-native:elasticloadbalancingv2:TargetGroup": allow("Configures AWS Native ELBv2 target groups."),
    "aws-native:elasticloadbalancingv2:Listener": allow("Configures AWS Native ELBv2 listeners."),
    "aws-native:elasticloadbalancingv2:ListenerRule": allow("Configures AWS Native ELBv2 listener routing rules."),
    "awsx:lb:ApplicationLoadBalancer": allow(
        "AWSX Application Load Balancer component; child resources are validated individually.",
    ),
    "awsx:lb:NetworkLoadBalancer": allow(
        "AWSX Network Load Balancer component; child resources are validated individually.",
    ),
    "awsx:lb:TargetGroupAttachment": allow("AWSX load balancer target group attachment component."),

    // ECR
    "aws:ecr/repository:Repository": allow("Private ECR repositories store sandbox container images."),
    "aws:ecr/lifecyclePolicy:LifecyclePolicy": allow("Configures ECR image expiration policies."),
    "aws-native:ecr:Repository": allowWithControls(
        "AWS Native ECR repositories are allowed; repository policies are checked by IAM-017.",
        ["IAM-017"],
    ),
    "awsx:ecr:Repository": allow("AWSX ECR repository component; child resources are validated individually."),

    // CloudWatch Logs & EventBridge
    "aws:cloudwatch/logGroup:LogGroup": allow("CloudWatch log groups store sandbox workload logs."),
    "aws:cloudwatch/eventRule:EventRule": allowWithControls(
        "EventBridge rules with an IAM role must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws:cloudwatch/eventTarget:EventTarget": allowWithControls(
        "EventBridge targets with an IAM role must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws-native:logs:LogGroup": allowWithControls(
        "AWS Native CloudWatch log groups are allowed; resourcePolicyDocument is checked by IAM-017.",
        ["IAM-017"],
    ),
    "aws-native:events:Rule": allowWithControls(
        "AWS Native EventBridge rules and inline targets with IAM roles must reference same-stack bounded IAM roles.",
        ["ESCAPE-011"],
    ),

    // SQS & SNS
    "aws:sqs/queue:Queue": allowWithControls(
        "SQS queues are allowed; inline policies and redrive policies are governed by IAM-017 and INTEGRATION-003.",
        ["IAM-017", "INTEGRATION-003"],
    ),
    "aws:sqs/queuePolicy:QueuePolicy": allowWithControls(
        "SQS queue policies are restricted to bounded same-account SNS delivery.",
        ["INTEGRATION-003"],
    ),
    "aws-native:sqs:Queue": allowWithControls("AWS Native SQS queues cannot set redriveAllowPolicy.", ["IAM-017"]),
    "aws-native:sqs:QueueInlinePolicy": allowWithControls(
        "AWS Native SQS inline queue policies are restricted to bounded same-account SNS delivery.",
        ["INTEGRATION-003"],
    ),
    "aws:sns/topic:Topic": allowWithControls(
        "SNS topics are allowed; inline topic policies are checked by IAM-017 and delivery feedback roles by ESCAPE-011.",
        ["IAM-017", "ESCAPE-011"],
    ),
    "aws:sns/topicSubscription:TopicSubscription": allowWithControls(
        "Subscribes sandbox targets to SNS topics; subscriptionRoleArn must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),
    "aws-native:sns:Topic": allowWithControls(
        "AWS Native SNS topics deliver sandbox notifications; deliveryStatusLogging feedback roles are checked by ESCAPE-011.",
        ["ESCAPE-011"],
    ),
    "aws-native:sns:Subscription": allowWithControls(
        "Subscribes sandbox targets to AWS Native SNS topics; subscriptionRoleArn must reference a same-stack bounded IAM role.",
        ["ESCAPE-011"],
    ),

    // WAFv2
    "aws:wafv2/webAcl:WebAcl": allow("Configures WAFv2 Web ACLs."),
    "aws:wafv2/webAclRule:WebAclRule": allow("Configures standalone WAFv2 Web ACL rules."),
    "aws:wafv2/ipSet:IpSet": allow("Configures WAFv2 IP sets."),
    "aws:wafv2/regexPatternSet:RegexPatternSet": allow("Configures WAFv2 regex pattern sets."),
    "aws:wafv2/ruleGroup:RuleGroup": allow("Configures WAFv2 rule groups."),
    "aws-native:wafv2:WebAcl": allow("Configures AWS Native WAFv2 Web ACLs."),
    "aws-native:wafv2:IpSet": allow("Configures AWS Native WAFv2 IP sets."),
    "aws-native:wafv2:RegexPatternSet": allow("Configures AWS Native WAFv2 regex pattern sets."),
    "aws-native:wafv2:RuleGroup": allow("Configures AWS Native WAFv2 rule groups."),

    // DynamoDB
    "aws:dynamodb/table:Table": allowWithControls(
        "DynamoDB tables are allowed; global table replicas and witnesses are restricted to approved Regions.",
        ["TARGET-002"],
    ),
    "aws-native:dynamodb:Table": allowWithControls(
        "AWS Native DynamoDB tables are allowed; inline resource policies are checked by IAM-017.",
        ["IAM-017"],
    ),

    // CloudFront
    "aws:cloudfront/originRequestPolicy:OriginRequestPolicy": allow("Configures CloudFront origin request policies."),
    "aws-native:cloudfront:OriginRequestPolicy": allow("Configures AWS Native CloudFront origin request policies."),
};
