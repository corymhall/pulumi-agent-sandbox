# Security model

## Purpose

This project limits an untrusted coding agent that provisions resources in an existing company AWS sandbox account.

The company designed the AWS account for a trusted human. The user wants to let an agent perform narrower tasks without giving the agent the same trust. The user cannot depend on changes to organization service control policies (SCPs), resource control policies (RCPs), or account governance.

This policy pack is a compensating control. It applies restrictions to AWS operations expressed through approved Pulumi providers. It does not provide the same API-level enforcement as an SCP or RCP.

## Account suitability

Use this policy pack only with a dedicated sandbox account that:

- contains no sensitive company, customer, production, or personal data;
- has no peering, VPN, Transit Gateway, Direct Connect, shared VPC, or other route to protected networks;
- has no existing workload role that the agent is allowed to pass to a service;
- can safely host public endpoints and workloads with unrestricted Internet egress; and
- is subject to cost monitoring and cleanup outside this policy pack.

The user must assume that agent-authored workloads can send any data and bounded workload credentials available to them to an external system. This is an accepted property of the model. Do not use this policy pack with a production account or an account that contains sensitive data or protected network access.

Pulumi Policy can deny newly declared network connections to protected environments. It cannot inspect the existing account and prove that the account satisfies these requirements.

## System model

The system has two separate execution environments.

### Agent sandbox

The agent sandbox:

- does not receive AWS credentials;
- cannot read credentials from the Pulumi runner;
- cannot call AWS APIs directly;
- can write Pulumi programs and request Pulumi operations; and
- can read the result returned by the Pulumi tool.

The agent, its generated program, its dependencies, and all resource inputs are untrusted.

### Pulumi runner

The Pulumi runner:

- runs separately from the agent sandbox;
- receives credentials for one user-selected AWS account;
- starts approved Pulumi providers;
- attaches this policy pack to every operation;
- supplies trusted policy configuration; and
- prevents the agent from changing credentials, policy configuration, policy-pack arguments, or runner controls.

The runner must ensure that generated program code cannot use its credentials or network access to call AWS directly. AWS access must be available only through approved Pulumi provider processes.

If any runner guarantee fails, this policy pack is not a sufficient security boundary.

## Trust boundaries

### Trusted

The model trusts:

- the user who selects the AWS account and trusted policy configuration;
- the runner sandbox and its AWS-access isolation;
- the policy pack source and installed dependencies;
- trusted policy configuration;
- the Pulumi CLI policy enforcement path; and
- the selected Pulumi provider binaries, subject to the limitations below.

### Untrusted

The model does not trust:

- agent-generated Pulumi code;
- resource names, policies, ARNs, account IDs, or other inputs selected by the agent;
- dependencies selected by the generated program;
- code or commands placed in managed compute resources;
- credentials or secret material produced by managed resources; or
- cloud resources created by an earlier agent operation.

An agent-created workload remains untrusted after the Pulumi operation finishes.

## Security objectives

The controls should prevent the agent from using Pulumi to:

1. Target an AWS account, partition, Region, endpoint, or credential source outside trusted configuration.
2. Create or recover credentials, passwords, tokens, or private keys that the agent can use.
3. Create unbounded IAM identities, policies, role trust, `PassRole` targets, or resource-policy grants.
4. Create an indirect AWS control path that is not visible to Pulumi Policy.
5. Give arbitrary workload code AWS authority above the trusted permissions boundary.
6. Grant public or cross-account access to protected data or unsupported resource-policy surfaces.
7. Create connections from the sandbox to protected company networks or resources.
8. Modify protected identities, audit resources, DNS, data, or other company infrastructure.
9. Create unbounded commercial commitments, capacity, or cost.
10. Use malformed or unknown security-critical values to avoid validation.

The policy pack should still support provider issue reproductions. Every resource type has one source-controlled allow or deny decision. A denied type cannot be enabled through policy configuration.

## Enforcement model

### Mandatory base policies

Base policies apply to every operation. They restrict:

- provider packages and provider configuration;
- target account and Region signals visible to Policy;
- credential-producing resources;
- IAM identity scope and permissions boundaries;
- role trust and resource-policy grants; and
- unsupported resource and execution paths.

### Resource-type gate and service policies

The mandatory resource-type gate contains the exact reviewed provider inventory and one source-controlled allow or deny decision for each type. Unknown types fail closed. Policy configuration cannot override a deny decision.

Allowed types remain subject to service and category policies that define:

- required and forbidden properties;
- IAM roles, actions, and resource targets;
- network paths and public exposure that require service-specific validation;
- cross-account data sources and destinations;
- credential-producing forms;
- cost and capacity limits; and
- behavior for unknown values.

An allowed resource type is not sufficient by itself. Its security-critical properties and same-stack relationships must also pass these policies.

### Trusted configuration

Trusted configuration can contain:

- the sandbox account ID;
- approved Regions;
- IAM name and path prefixes;
- the exact permissions-boundary ARN;
- approved AWS service principals; and
- resource, network, and cost limits.

The runner supplies this configuration outside the agent-controlled workspace. Policy configuration is not a Pulumi stack input and must not be writable by the agent.

## Indirect provisioning and compute

Indirect provisioning resources can create child resources or perform AWS control-plane actions that Pulumi Policy cannot inspect. CloudFormation, Service Catalog, SSM automation, deployment systems, Step Functions AWS SDK integrations, and similar orchestration paths are denied by default.

Compute workloads are allowed. Lambda, EC2, ECS, EKS, Batch, App Runner, and similar services can run arbitrary agent-authored code. This code is untrusted by design. The policy pack does not inspect or approve its behavior.

An allowed workload must use no AWS role or a bounded role created in the same stack. Stack validation must follow the workload role property's Pulumi dependency to the IAM role and validate its name, path, trust policy, and exact permissions boundary. An unknown role value alone is not proof of a same-stack role.

Public workload ingress and unrestricted Internet egress are allowed. Capacity policies limit traffic-driven and workload-driven cost. Network policies still deny connections to protected networks and unsupported cross-account sharing.

## IAM model

Provider reproductions can require IAM resources. The resource-type gate therefore allows the narrow IAM inventory supported by the bounded IAM policies and denies all other IAM types.

Created roles and users must use the configured sandbox naming scope. Supported identities must use the exact trusted permissions boundary. Inline policies and policy attachments can target only sandbox roles. Workload resources can reference only roles created in the same stack.

Every role trust policy is limited to an exact, trusted allowlist of AWS service principals. The policy does not need to derive a different principal allowlist from each workload type. AWS account, role, user, federated, and public principals remain denied.

The permissions boundary limits the authority of an agent-created role after an AWS service assumes it. Treat the full boundary as authority available to arbitrary workload code. The boundary must remain safe if a workload extracts and discloses its temporary credentials. The boundary policy and other protected control-plane identities must not be agent-manageable resources.

Resource-policy grants are denied unless a specific integration policy owns and validates the complete grant. Current examples include bounded S3-to-Lambda, EventBridge-to-Lambda, and SNS-to-SQS integrations.

## Credential model

Only approved provider processes receive the injected AWS credentials. Provider authentication inputs are denied so the agent cannot select static keys, profiles, role assumption, web identity, credential files, or metadata endpoints.

Resources that always generate reusable credentials or private material are denied by the resource-type gate. Property policies deny credential-producing forms of otherwise allowed resource types.

A workload with an execution role can intentionally obtain its temporary workload credentials. This is accepted only because the trusted boundary limits those credentials. Runner credentials must never reach a managed workload.

Pulumi secret marking prevents accidental display. It is not an authorization boundary against agent-generated code.

## Known limitations

Pulumi Policy is not an AWS API authorization layer.

1. A resource policy callback inspects desired resource inputs, not every AWS API request made by a provider.
2. A provider bug can make calls that do not match the declared resource inputs.
3. Some provider invokes, methods, or actions may not pass through managed-resource validation.
4. A resource can create hidden child resources or perform later actions unless the policy denies that resource form.
5. Removal of a resource from a program does not always provide enough information for Policy to authorize the resulting deletion.
6. Preview values can be unknown. Security-critical unknown behavior must be tested with real previews and updates.
7. Policy cannot provide an AWS budget, stop a running workload at a spend threshold, or recycle an account.
8. Policy cannot prove that the selected account contains no sensitive data or existing protected network routes.
9. Public ingress and unrestricted egress allow workloads to communicate with arbitrary external systems.
10. Pulumi state, logs, diagnostics, and outputs can contain sensitive values and require separate handling.
11. A compromised runner, policy dependency, Pulumi CLI, or provider is outside the protection supplied by this pack.

These limits must remain visible in user documentation. A policy must not claim an API-level guarantee that it cannot enforce.

## Required operational controls

The system that runs this policy pack must:

- keep the agent and Pulumi runner in separate sandboxes;
- expose AWS access only to approved provider processes;
- fix the AWS credentials and target account before agent code runs;
- verify that the account satisfies the account suitability requirements;
- attach the mandatory policy pack to preview and update operations;
- keep policy configuration outside the agent workspace;
- prevent unapproved plugins, providers, and policy packs;
- protect Pulumi state, logs, and secret outputs;
- apply execution time, memory, and output limits; and
- record the program, policy configuration, preview, update result, and violations for audit.

## Validation requirements

Unit tests are necessary but not sufficient. Security-critical policies require real Pulumi tests that prove:

- default and explicit provider behavior;
- policy configuration loading;
- unknown-value behavior during preview;
- remediation behavior during preview and update;
- AWS and AWS Native property adapters;
- component child-resource visibility;
- provider invoke and method behavior where relevant;
- replacement and deletion behavior; and
- failure when the policy pack or required configuration is absent.

`RULES.md` contains the rule inventory and implementation status. `README.md` contains local development and policy configuration instructions.
