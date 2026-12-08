# Security model

## Introduction

Developers often have broad access to sandbox AWS accounts. This access helps developers experiment and provision infrastructure without a long approval process. Organizations accept this risk because they place a level of trust in their employees.

The risk changes when a developer uses an AI agent. Giving the agent the developer's AWS credentials extends that trust to the agent, its tools, its dependencies, and the code that it generates. An agent can make mistakes, follow malicious instructions, or request resources that continue to operate after the agent session ends.

The goal is to let agents create useful infrastructure while preventing two outcomes:

- durable AWS access that can leave the sandbox; and
- unexpectedly high or continuing cost.

This policy pack is one part of the system that provides these guarantees. It is not sufficient by itself.

## Control strategy

There are two general ways to limit an infrastructure deployment:

- Create a small allowlist of AWS API permissions in advance.
- Allow broad provisioning access, but add guardrails that prevent specific harmful outcomes and prevent bypass of those guardrails.

A small permission allowlist is difficult to maintain for a general-purpose infrastructure agent. Required permissions change by service, resource properties, current state, and whether an update must roll back. An incomplete allowlist can prevent an agent from creating ordinary infrastructure or cleaning up after a failed operation.

This system therefore uses guardrails and bypass prevention. Agents can use ordinary AWS services and create workload roles. AWS controls set the hard authorization boundary. This policy pack evaluates Pulumi resource requests earlier and gives the agent a specific explanation when a request is not permitted.

## Deployment flow

A deployment has the following actors:

1. A developer starts an agent inside an agent sandbox.
2. A trusted runner obtains temporary credentials for a fixed agent IAM role. Pulumi ESC can provide these credentials.
3. The runner gives the credentials only to approved Pulumi provider processes.
4. The provider creates the resources requested by the Pulumi program.
5. Deployed workloads use separate workload IAM roles.

The agent and the generated Pulumi program must not receive the provider credentials. If they receive the credentials, they can call AWS directly and bypass this policy pack.

Developers use a separate administrator role. This lets a trusted developer inspect, repair, and delete sandbox resources without giving the same access to the agent.

## Required controls

### Separate sandbox accounts

Agents should operate only in dedicated or isolated sandbox AWS accounts that contain no sensitive data or private connectivity to production, corporate, or other protected networks.

This separation is necessary because agents can create arbitrary workloads. Workload code, workload data, and temporary workload credentials can become public or leave the account. The system accepts this behavior. Account isolation prevents it from exposing protected resources or networks. When a sandbox account is shared with other developers who create unbounded resources, scoping agent-managed IAM roles, managed policies, and instance profiles to a dedicated IAM path (`/sandbox-agent/*`) prevents IAM privilege escalation and `iam:PassRole` abuse against other IAM roles, and denying `sts:AssumeRole` blocks role chaining. However, broad non-IAM permissions inside the boundary (such as updating an existing Lambda function or running SSM/ECS commands) can still modify or invoke pre-existing coworker workloads under their already-attached roles without calling `iam:PassRole`. Move to a dedicated sandbox AWS account when full isolation from other workloads is required.

### Separate developer and agent roles

Developers and agents must use different IAM roles. The agent sandbox must not have access to developer credentials or the ability to assume the developer role.

This separation lets AWS guardrails restrict all sandbox identities except explicitly approved developer roles. It also prevents an agent from bypassing its restrictions by using the developer's trusted access.

### Service control policies and self-perpetuating boundaries

When AWS Organizations SCPs are available, attach SCPs to the sandbox account or parent OU to deny restricted actions for every principal except approved developer roles.

When SCPs cannot be created (for example, in a shared developer sandbox account), attach a **two-boundary architecture** instead:

- Attach a **provisioner permissions boundary** directly to the agent provisioner role. Inside that policy:
    - Scope IAM role, managed-policy, and instance-profile creations and mutations strictly to an agent-owned IAM path (for example `arn:aws:iam::<account-id>:{role,policy,instance-profile}/sandbox-agent/*`).
    - Require `iam:PermissionsBoundary` equal to the separate **workload permissions boundary** ARN on `iam:CreateRole`, `iam:PutRolePermissionsBoundary`, and role policy attachment/inline-policy operations.
    - Because `iam:PassRole` does not support `iam:PermissionsBoundary` or reliable `aws:ResourceTag` conditions, scope `iam:PassRole`, `iam:UpdateAssumeRolePolicy`, and role/instance-profile mutations directly by resource ARN to `/sandbox-agent/*`. This structurally prevents passing or modifying pre-existing coworker roles outside `/sandbox-agent/`.
    - Restrict `iam:CreateServiceLinkedRole` by `iam:AWSServiceName`, deny modifications to both boundary policies, and deny protected control-plane roles (human admin, SSO, Control Tower, bootstrap, and provisioner roles), `sts:AssumeRole`/federation, durable credentials, commercial commitments/Marketplace, irreversible locks (including S3 Object Lock Compliance retention), audit-trail/security-tool disabling, network-escape links, and unapproved Regions (`aws:RequestedRegion` + `s3:LocationConstraint`).
- Attach a stricter **workload permissions boundary** to every agent-created role. It inherits the same service, commitment, lock, STS, and Region guardrails while denying all `iam:*` write actions so compromised workloads cannot mint or modify roles.

Neither SCPs nor permissions boundaries restrict external principals or AWS service-linked roles. Note that SCPs do not apply to identities inside the AWS Organizations management account, whereas an IAM permissions boundary attached to a role still restricts that role even inside the management account. Other controls must cover those cases when they can cause one of the outcomes in this model.

### Resource control policies

An external principal can use a resource policy without using an IAM identity from the sandbox account. An SCP on the sandbox account does not restrict that external principal.

Where AWS supports them, resource control policies can prevent external principals from using sandbox resources in ways that create continuing cost. RCP support is not available for every resource type, so this policy pack can also deny unsupported external grants when they create material cost.

### Permissions boundaries

Agents need to create IAM roles for ordinary workloads such as Lambda functions, ECS tasks, and EC2 instances. Prohibiting role creation would make many normal AWS architectures unavailable. The system instead permits workload roles while limiting their maximum authority with a trusted permissions boundary.

A permissions boundary is effective only when the system also prevents bypass. The agent must not be able to:

- create a workload role without the boundary;
- remove the boundary from a role;
- change or delete the boundary policy;
- create or modify a role that is exempt from the boundary; or
- assume a trusted developer or control-plane role.

AWS IAM controls (a two-boundary split with `/sandbox-agent/*` path-scoped `iam:PassRole`, or SCPs where available) provide the hard AWS authorization enforcement. This policy pack attaches the trusted workload boundary and optional `/sandbox-agent/` IAM path prefix to declared IAM resources during remediation, validates path/prefix and collision constraints, and checks that workloads refer to those same-stack bounded roles.

### Mandatory Pulumi policy

The trusted runner must apply this mandatory policy pack to every Pulumi preview and update. Policy configuration must come from outside the agent-controlled workspace.

The agent must not be able to change providers, credentials, policy configuration, or runner controls. Otherwise, it could move the AWS operation outside the policy evaluation path.

The policy pack denies unknown resource types. A new provider resource remains unavailable until its authority and cost behavior are reviewed.

### Automated cleanup

Sandbox accounts need automated cleanup that does not depend on the agent. Even an approved resource has a cost while it continues to exist. An agent session can fail or end before it deletes its resources.

Preview-time cost limits reduce the maximum expected cost of one resource. Cleanup limits how long that cost continues. Both controls are necessary.

## Preventing durable AWS access

The direct example of credential escape is an IAM access key:

1. The agent creates an access key.
2. The key leaves the sandbox.
3. An external actor uses the key after the agent session ends.
4. The external actor creates resources and cost in the account.

Denying access-key resources is not sufficient. A workload can create the credential on behalf of the agent:

1. The agent creates a Lambda function with an administrator role.
2. The function creates an access key or another durable credential.
3. The function sends the credential to an external actor.
4. The external actor continues to use the account.

For this reason, the policy must control both credential-producing resources and the authority of deployed workloads. Every workload role must stay within the trusted permissions boundary. The boundary must deny actions that create durable credentials or another path to unbounded AWS authority.

Temporary workload credentials can leave the account. This is accepted because their effective permissions remain inside the trusted boundary and they expire. The boundary must remain safe if an agent intentionally discloses every temporary credential available to its workloads.

## Preventing high cost

Agents should be able to create infrastructure, but they do not need resource sizes or commercial products that can create a large bill.

Cost controls focus on resource properties that Pulumi Policy can inspect before creation. Examples include:

- EC2 instance type and fleet size;
- database class, storage, IOPS, and node count;
- autoscaling maximums;
- serverless memory, concurrency, and capacity;
- expensive network appliances and gateways;
- log volume and retention; and
- multi-Region replication.

The policy also denies commercial commitments that cannot be stopped through ordinary resource cleanup. Examples include Savings Plans, reserved capacity, dedicated hosts, domain registration, and paid subscriptions such as AWS Shield Advanced.

Not every AWS cost can be bounded by a Pulumi resource property. Request volume, data transfer, external use of public resources, and resources created outside Pulumi need AWS authorization controls, service quotas, budgets, monitoring, and cleanup automation.

## Accepted risks

This model accepts the following behavior inside the dedicated sandbox account:

- public workload ingress;
- unrestricted Internet egress;
- public or externally shared agent-created data;
- arbitrary agent-authored workload code; and
- disclosure of bounded temporary workload credentials.

These behaviors are not reasons to deny a resource unless they create durable AWS access, protected network connectivity, a commercial commitment, or unacceptable cost.

## Limits

Pulumi Policy can evaluate only the resources, inputs, options, and relationships exposed during a Pulumi operation. It cannot inspect direct AWS API calls, prove that runner isolation is correct, control all later workload activity, or guarantee cleanup.

SCPs, RCPs, IAM controls, service quotas, budgets, monitoring, and cleanup automation must enforce the parts of the system outside the Pulumi Policy surface.

This policy pack is not a security boundary if the required controls and account assumptions in this document are false.
