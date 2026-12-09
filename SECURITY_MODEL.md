# Security model

## Introduction

Developers often have broad access to sandbox AWS accounts. This access helps developers experiment and provision infrastructure without a long approval process. Organizations accept this risk because they place a level of trust in their employees.

The risk changes when a developer uses an AI agent. Giving the agent the developer's AWS credentials extends that trust to the agent, its tools, its dependencies, and the code that it generates. An agent can make mistakes, follow malicious instructions, or request resources that continue to operate after the agent session ends.

The goal is not to remove the ability to provision infrastructure. The goal is to let agents create useful infrastructure while preventing two outcomes:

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

Agents must operate only in dedicated sandbox AWS accounts. These accounts must not contain sensitive resources or private connectivity to production, corporate, or other protected networks.

This separation is necessary because agents can create arbitrary workloads. Workload code, workload data, and temporary workload credentials can become public or leave the account. The system accepts this behavior. Account isolation prevents it from exposing protected resources or networks.

When an account is shared with other developers, scoping agent IAM identities to a dedicated path prevents IAM escalation and passing pre-existing roles. Broad non-IAM permissions can still reach existing workloads, so full isolation requires a dedicated account.

### Separate developer and agent roles

Developers and agents must use different IAM roles and different Pulumi identities. The agent sandbox must not have access to developer credentials or the ability to assume the developer role.

This separation lets AWS guardrails and Pulumi policy configuration distinguish between developer and agent runs. An organization-wide policy group can then exempt allowlisted personal developer accounts using trusted environment configuration while enforcing the pack on every agent run.

### Service control policies

The sandbox account should have service control policies that deny restricted actions for every principal except approved developer roles. The SCP is attached to the account or one of its parent organizational units. Principal conditions identify the developer roles that are exempt from a deny statement.

When AWS Organizations SCPs are not available, attach a provisioner permissions boundary directly to the agent role instead. That boundary limits IAM management and role passing to a dedicated agent path and requires every created role to carry a stricter workload permissions boundary.

This design restricts the agent provisioner role, agent-created workload roles, and unexpected new roles by default. Restricting only the provisioner role is insufficient because a deployed Lambda function, container, or virtual machine uses its own workload role.

SCPs do not restrict external principals, service-linked roles, or identities in the AWS Organizations management account. Other controls must cover these cases when they can cause one of the outcomes in this model.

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

SCPs and IAM permissions provide the AWS authorization controls. This policy pack checks that declared workload roles use the trusted boundary and that workloads refer to those bounded roles.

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
