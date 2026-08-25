# Proposed rules for the Pulumi agent sandbox

## Status

This document is an inventory of rules for this TypeScript Pulumi policy pack. A rule remains proposed until its implementation is exported from `policies/index.ts` and it has unit tests.

### Implemented rules

| Implementation                                             | Rule                                                              | Tests                                                           |
| ---------------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------- |
| `policies/exec/denyDynamicProviderResourceTypes.ts`        | `EXEC-001`: deny Node.js and Python dynamic resources             | `policies/exec/denyDynamicProviderResourceTypes.test.ts`        |
| `policies/exec/restrictResourcePackages.ts`                | `EXEC-002`: allow only `aws`, `awsx`, and `aws-native` packages   | `policies/exec/restrictResourcePackages.test.ts`                |
| `policies/cred/denyCredentialProducingResources.ts`        | `CRED-006`: deny credential-producing resources and forms         | `policies/cred/denyCredentialProducingResources.test.ts`        |
| `policies/data/denyExplicitKmsKeyPolicies.ts`              | `DATA-007`: require default KMS IAM delegation                    | `policies/data/denyExplicitKmsKeyPolicies.test.ts`              |
| `policies/iam/denyAllIamResources.ts`                      | `IAM-001`: optional strict denial of all IAM resources            | `policies/iam/denyAllIamResources.test.ts`                      |
| `policies/iam/requireBoundedIamResources.ts`               | `IAM-002`: require bounded sandbox IAM resources                  | `policies/iam/requireBoundedIamResources.test.ts`               |
| `policies/iam/restrictIamRoleTrust.ts`                     | `IAM-012`: restrict IAM role trust to services                    | `policies/iam/restrictIamRoleTrust.test.ts`                     |
| `policies/iam/denyUnsupportedResourcePolicies.ts`          | `IAM-017`: deny unsupported resource-policy grants                | `policies/iam/denyUnsupportedResourcePolicies.test.ts`          |
| `policies/iam/denyOrganizationAndAccountResources.ts`      | `IAM-019`: deny Organizations and account resources               | `policies/iam/denyOrganizationAndAccountResources.test.ts`      |
| `policies/integration/allowS3LambdaInvocation.ts`          | `INTEGRATION-001`: allow bounded S3-to-Lambda invocation          | `policies/integration/allowS3LambdaInvocation.test.ts`          |
| `policies/integration/allowEventBridgeLambdaInvocation.ts` | `INTEGRATION-002`: allow bounded EventBridge-to-Lambda invocation | `policies/integration/allowEventBridgeLambdaInvocation.test.ts` |
| `policies/integration/allowSnsSqsDelivery.ts`              | `INTEGRATION-003`: allow bounded SNS-to-SQS delivery              | `policies/integration/allowSnsSqsDelivery.test.ts`              |
| `policies/target/requireApprovedAwsRegions.ts`             | `TARGET-002`: require approved AWS Regions                        | `policies/target/requireApprovedAwsRegions.test.ts`             |
| `policies/target/requireEnvironmentAwsCredentials.ts`      | `TARGET-003`: prohibit provider authentication inputs             | `policies/target/requireEnvironmentAwsCredentials.test.ts`      |
| `policies/target/denyCustomAwsServiceEndpoints.ts`         | `TARGET-004`: deny custom AWS service endpoints                   | `policies/target/denyCustomAwsServiceEndpoints.test.ts`         |

## Security objective

Restrict the AWS managed resources that an untrusted agent can request through Pulumi. Resource policies in this repository inspect resource inputs and options that the Pulumi Policy SDK exposes before create or update operations.

The rules aim to prevent managed resources from:

- targeting unapproved AWS accounts, partitions, or Regions;
- producing credentials or delegating unapproved AWS authority;
- exposing private data or services;
- creating unbounded per-resource cost;
- modifying protected infrastructure; or
- using a resource type or property form that the policy pack cannot classify.

The default posture is deny by default. A policy profile must explicitly add each permitted capability.

## Scope

Include a rule in this inventory only when this repository can implement or test it with the current Pulumi Policy SDK. Mark a rule as limited when resource callbacks expose only part of the information needed for the check.

## Terms

- **Agent sandbox**: The untrusted agent, program, language runtime, local components, dependencies, and writable workspace.
- **Policy profile**: Trusted policy configuration that defines approved accounts, Regions, capabilities, limits, and exceptions.
- **Managed-resource gate**: Per-resource Pulumi Policy analysis of resource inputs and options before a create or update operation.
- **Capability**: Permission to provision a defined set of resource types with defined property constraints.
- **Escape path**: A managed resource that can produce credentials, delegate authority, provision hidden child resources, or perform unreviewed AWS actions.

## Priority

| Priority | Meaning                                                                                                                                   |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| **P0**   | Required for the initial mandatory resource-policy profile. Prevents a direct authority or containment escape through a managed resource. |
| **P1**   | Required for a generally useful shared sandbox. Contains network, data, lifecycle-option, and high-cost risk.                             |
| **P2**   | Recommended for metadata, ownership, cost hygiene, auditability, and safe defaults.                                                       |
| **P3**   | Optional organization controls and security best practices implemented as resource policies.                                              |

## Enforcement surfaces

| Surface                           | Meaning                                                                                                                      |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| **Resource Policy**               | Can be implemented with a mandatory per-resource Pulumi policy using resource inputs or options exposed by the current SDK.  |
| **Resource Policy, limited**      | Can check only the part of the rule exposed to current resource callbacks. The rule and its tests must state the limitation. |
| **Resource Policy / remediation** | Can validate the resource and can apply an unambiguous remediation through the current SDK.                                  |
| **Test requirement**              | Applies to this repository's policy unit or integration tests.                                                               |

---

# P0: execution integrity and bypass prevention

| ID       | Proposed rule                                                    | Surface                  | Notes                                                                                                                                                                                                         |
| -------- | ---------------------------------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| EXEC-001 | Deny dynamic-provider resource types.                            | Resource Policy          | Implemented for the Node.js and Python dynamic-resource type tokens in `policies/exec/denyDynamicProviderResourceTypes.ts`.                                                                                   |
| EXEC-002 | Deny unknown provider and resource packages by default.          | Resource Policy          | Implemented in `policies/exec/restrictResourcePackages.ts` with an initial allowlist of `aws`, `awsx`, and `aws-native`.                                                                                      |
| EXEC-003 | Deny opaque resource types that the policy pack cannot classify. | Resource Policy          | A policy profile can add an explicit exception.                                                                                                                                                               |
| EXEC-004 | Treat unresolvable security-critical inputs as denied.           | Resource Policy, limited | The implementation needs a clear preview rule because normal preview values can be unknown. The update must not proceed with an unvalidated account, principal, policy, Region, size, or public-access value. |

## P0: target and provider properties

A resource callback can inspect the associated provider identity and properties when the Policy SDK supplies them. Deny the resource when a required provider property is absent, unknown, or unsupported.

| ID         | Proposed rule                                                 | Surface         | Notes                                                                                                                                                                                                |
| ---------- | ------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TARGET-002 | Require approved provider and resource Regions.               | Resource Policy | Implemented in `policies/target/requireApprovedAwsRegions.ts`: providers use `us-east-2`; resources inherit it or use it explicitly, with narrow `us-east-1` exceptions.                             |
| TARGET-003 | Require AWS credentials to come from the process environment. | Resource Policy | Implemented in `policies/target/requireEnvironmentAwsCredentials.ts`; deny provider static keys, tokens, profiles, credential files, role assumption, web identity, and metadata endpoint selection. |
| TARGET-004 | Deny custom AWS service endpoints.                            | Resource Policy | Implemented in `policies/target/denyCustomAwsServiceEndpoints.ts`; denies the `endpoints` provider property for `pulumi-aws` and `aws-native`.                                                       |
| TARGET-005 | Deny insecure transport and TLS bypass settings.              | Resource Policy | This includes insecure endpoint and certificate validation options.                                                                                                                                  |

`TARGET-002` allows `us-east-1` for ACM certificate resources because CloudFront viewer certificates must be in that Region, and for WAFv2 resources whose `scope` is `CLOUDFRONT` because AWS requires the `us-east-1` endpoint. See the [CloudFront certificate Region requirement](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html#https-requirements-aws-region) and the [AWS WAF endpoint requirement](https://docs.aws.amazon.com/waf/latest/APIReference/Welcome.html).

`TARGET-003` expects ESC to project `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` into the process environment. These values do not appear in managed provider inputs. See [Dynamically generate credentials via Pulumi ESC](https://www.pulumi.com/registry/packages/aws/installation-configuration/#dynamically-generate-credentials-via-pulumi-esc).

`TARGET-003` can prove only that prohibited authentication properties are absent from managed provider inputs. It cannot inspect the process environment or prove that credentials came from ESC. The runtime environment must remove other AWS credential-source variables and files and prevent fallback to workload metadata credentials.

## P0: credential creation and disclosure

| ID       | Proposed rule                                                                                                           | Surface         | Notes                                                                                                                                                                                                         |
| -------- | ----------------------------------------------------------------------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CRED-006 | Deny managed resource types and input forms that create or expose agent-usable credentials, private keys, or passwords. | Resource Policy | Implemented in `policies/cred/denyCredentialProducingResources.ts` with an exact resource-type inventory and checks for secret generation, EC2 password retrieval, and generated AWS Native EC2 key material. |

IAM rules own IAM users, identity providers, signing certificates, and protected execution identities. Data and network rules own public or cross-account delivery paths. Pulumi secret marking does not make a credential safe from the untrusted program because the program can consume a secret output.

## P0: IAM and authority escalation

The normal provider-reproduction profile permits bounded IAM roles and policies. A trusted AWS permissions boundary limits their effective authority. The strict profile can instead deny all IAM resources.

| ID      | Proposed rule                                                                                               | Surface                       | Notes                                                                                                                                     |
| ------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| IAM-001 | Deny all IAM resources in the optional strict profile.                                                      | Resource Policy               | Implemented in `policies/iam/denyAllIamResources.ts`; disabled by default because provider reproductions need IAM resources.              |
| IAM-002 | Allow only approved IAM resource types and sandbox identities, and attach the trusted permissions boundary. | Resource Policy / remediation | Implemented in `policies/iam/requireBoundedIamResources.ts`; requires exact trusted boundary, name prefix, and path prefix configuration. |
| IAM-012 | Restrict role trust to exact approved AWS service principals and `sts:AssumeRole`.                          | Resource Policy               | Implemented in `policies/iam/restrictIamRoleTrust.ts`; AWS and federated principals are not supported.                                    |
| IAM-017 | Deny resource-policy grants that are not owned by a narrow supported integration rule.                      | Resource Policy               | Implemented in `policies/iam/denyUnsupportedResourcePolicies.ts`; also denies unsupported Lambda permission principals.                   |
| IAM-019 | Deny Organizations and account-management resources.                                                        | Resource Policy               | Implemented in `policies/iam/denyOrganizationAndAccountResources.ts`; denies Organizations and account resource type packages.            |

The sandbox AWS identity must independently require the exact permissions boundary on `CreateRole` and `CreateUser`, prevent changes to the boundary policy, restrict `PassRole`, and restrict IAM targets to the sandbox naming scope. Policy remediation applies only to resources registered through Pulumi and does not control direct AWS API calls.

## P0: supported service integrations

| ID              | Proposed rule                                                             | Surface         | Notes                                                                                                      |
| --------------- | ------------------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------- |
| INTEGRATION-001 | Allow S3 to invoke Lambda only from a same-account sandbox bucket.        | Resource Policy | Requires exact action, S3 principal, source account, bucket ARN, and sandbox function naming scope.        |
| INTEGRATION-002 | Allow EventBridge to invoke Lambda only from a same-account sandbox rule. | Resource Policy | Requires exact action, EventBridge principal, source account, rule ARN, and sandbox function naming scope. |
| INTEGRATION-003 | Allow SNS to send to SQS only from a same-account sandbox topic.          | Resource Policy | Requires exact action, SNS principal, source account, topic ARN, queue ARN, and queue target.              |

All other resource-policy principal grants are denied by `IAM-017`. The integration rules require trusted `sandboxAccountId` and `sandboxNamePrefix` configuration.

## P0: indirect provisioning and executable escape paths

An allowed resource can delegate AWS authority to another service or provision resources that Policy cannot inspect. The strict profile denies these paths. Capability profiles can add narrowly constrained exceptions.

| ID         | Proposed rule                                                                                                                          | Surface                  | Notes                                                                                                                                 |
| ---------- | -------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------- |
| ESCAPE-001 | Deny CloudFormation stacks, stack sets, and custom resources.                                                                          | Resource Policy          | Their child resources are not normal Pulumi resources in the analyzed graph.                                                          |
| ESCAPE-002 | Deny Service Catalog provisioned products and portfolios that can launch products.                                                     | Resource Policy          | They can create resources outside the Pulumi graph.                                                                                   |
| ESCAPE-003 | Deny arbitrary SSM documents, associations, commands, automation, and maintenance-window tasks.                                        | Resource Policy          | They can execute commands on managed systems.                                                                                         |
| ESCAPE-004 | Deny CodeBuild, CodePipeline, CodeDeploy, and other arbitrary build or deployment jobs by default.                                     | Resource Policy          | Build specifications and deployment hooks can execute code with a service role.                                                       |
| ESCAPE-005 | Deny Lambda functions, layers, extensions, and arbitrary container images in the strict profile.                                       | Resource Policy          | A capability profile can allow them only with bounded roles, network controls, source controls, and capacity limits.                  |
| ESCAPE-006 | Deny EC2 instances, launch templates, launch configurations, Image Builder, and user data in the strict profile.                       | Resource Policy          | User data and images execute arbitrary code.                                                                                          |
| ESCAPE-007 | Deny ECS, EKS, Batch, App Runner, Elastic Beanstalk, EMR, Glue, SageMaker, and similar compute in the strict profile.                  | Resource Policy          | Each approved compute capability needs service-specific role, image, network, and size rules.                                         |
| ESCAPE-008 | Deny Step Functions, EventBridge targets, scheduler targets, and API integrations that can call unapproved AWS actions.                | Resource Policy          | Service integrations can perform operations under a delegated role.                                                                   |
| ESCAPE-009 | Deny Bedrock agents, action groups, automation, and other services that can invoke tools or AWS actions.                               | Resource Policy          | Model invocation without action authority can be a separate capability.                                                               |
| ESCAPE-010 | Deny nested IaC, deployment, automation, orchestration, and resource-management services not explicitly classified by the policy pack. | Resource Policy          | This is a category rule backed by a versioned resource-type inventory.                                                                |
| ESCAPE-011 | Require every allowed executable workload to use an approved service role.                                                             | Resource Policy          | The role must pass the IAM rules in this document.                                                                                    |
| ESCAPE-012 | Require approved source locations, image registries, image digests, runtimes, handlers, entry points, and architectures.               | Resource Policy          | Deny mutable public images and unreviewed code locations.                                                                             |
| ESCAPE-013 | Deny privileged containers, host networking, host PID/IPC, host paths, Docker sockets, and broad Linux capabilities.                   | Resource Policy          | Apply to ECS, EKS, Batch, and related services.                                                                                       |
| ESCAPE-014 | Deny workload access to instance metadata credentials except where a reviewed capability needs it.                                     | Resource Policy, limited | Apply IMDSv2 and hop-limit controls for EC2. Other services need service-specific controls.                                           |
| ESCAPE-015 | Deny visible workload network-egress settings by default in strict compute profiles.                                                   | Resource Policy, limited | Validate security groups, routes, public addresses, and service-specific network properties exposed on managed resources.             |
| ESCAPE-016 | Deny managed return channels that can expose role credentials or protected data to the agent.                                          | Resource Policy, limited | Check public endpoints, logging, messaging, storage, and egress properties. No single resource callback proves the complete property. |

---

# P1: network and exposure containment

| ID      | Proposed rule                                                                                                        | Surface         | Notes                                                                                                    |
| ------- | -------------------------------------------------------------------------------------------------------------------- | --------------- | -------------------------------------------------------------------------------------------------------- |
| NET-001 | Deny ingress from `0.0.0.0/0` and `::/0` by default.                                                                 | Resource Policy | A profile can allow exact ports and protocols for an approved public service.                            |
| NET-002 | Deny unrestricted ingress protocol or port ranges.                                                                   | Resource Policy | Reject all-protocol and broad port-range rules unless explicitly approved.                               |
| NET-003 | Deny default security groups with permissive rules.                                                                  | Resource Policy | Prefer dedicated, named security groups.                                                                 |
| NET-004 | Deny public IP assignment by default.                                                                                | Resource Policy | Cover subnets, network interfaces, instances, launch templates, ECS tasks, and managed services.         |
| NET-005 | Deny public-facing load balancers by default.                                                                        | Resource Policy | A public-web capability can add TLS, WAF, port, and target constraints.                                  |
| NET-006 | Deny public service endpoints for databases, caches, search, analytics, Kubernetes, and management APIs.             | Resource Policy | Use service-specific public-access properties.                                                           |
| NET-007 | Deny Internet gateways, egress-only gateways, NAT gateways, and public routes in the strict profile.                 | Resource Policy | A networked profile can explicitly permit a governed egress design.                                      |
| NET-008 | Deny VPC peering, Transit Gateway attachments, VPN, Direct Connect, Cloud WAN, and network-manager links.            | Resource Policy | Prevent connection to corporate or cross-account networks.                                               |
| NET-009 | Deny AWS RAM shares and subnet sharing outside approved accounts.                                                    | Resource Policy | Treat all cross-account network sharing as an explicit capability.                                       |
| NET-010 | Deny PrivateLink endpoint services exposed to unknown principals.                                                    | Resource Policy | Interface endpoints used as clients can be separately allowed.                                           |
| NET-011 | Deny VPC endpoint policies that grant broad or cross-account access.                                                 | Resource Policy | Apply normalized IAM policy checks.                                                                      |
| NET-012 | Deny Route 53 domain registration, transfer, and hosted-zone changes outside approved sandbox zones.                 | Resource Policy | Prevent changes to production DNS and commercial domain commitments.                                     |
| NET-013 | Deny CloudFront, Global Accelerator, API Gateway, function URLs, and other global or public entry points by default. | Resource Policy | Add explicit capability profiles for public applications.                                                |
| NET-014 | Require TLS for approved public listeners and endpoints.                                                             | Resource Policy | Enforce current minimum protocol versions and approved certificates.                                     |
| NET-015 | Deny certificates for unapproved domains and private CAs.                                                            | Resource Policy | Certificate requests can affect domain control and incur cost.                                           |
| NET-016 | Deny security-group references to unknown VPCs, accounts, and security groups.                                       | Resource Policy | Exact same-profile references can be allowed.                                                            |
| NET-017 | Restrict egress CIDRs, ports, prefix lists, and service endpoints.                                                   | Resource Policy | The strict profile denies unrestricted egress. Other profiles can allow HTTPS or approved AWS endpoints. |
| NET-018 | Deny flow-log and network-log delivery to unapproved destinations.                                                   | Resource Policy | Logs can contain sensitive network metadata.                                                             |

# P1: data access, isolation, and durability

| ID       | Proposed rule                                                                                                                             | Surface                       | Notes                                                                                                                                                                     |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| DATA-001 | Deny public S3 access through ACLs, bucket policies, website hosting, or public-access-block changes.                                     | Resource Policy               | Require all four public access block settings where applicable.                                                                                                           |
| DATA-002 | Deny public or anonymous access for every supported data service.                                                                         | Resource Policy               | Cover OpenSearch, snapshots, databases, queues, topics, registries, logs, analytics, and backups.                                                                         |
| DATA-003 | Deny cross-account replication, backup copy, snapshot share, log delivery, event delivery, and export unless the destination is approved. | Resource Policy               | Validate every destination account and ARN.                                                                                                                               |
| DATA-004 | Require encryption at rest for storage and data services.                                                                                 | Resource Policy / remediation | Use service-managed keys by default or approved KMS keys.                                                                                                                 |
| DATA-005 | Require encryption in transit where the service exposes a setting.                                                                        | Resource Policy               | Include databases, caches, load balancers, search, queues, and streaming services.                                                                                        |
| DATA-006 | Deny use of KMS keys from unknown accounts.                                                                                               | Resource Policy               | Validate key ARN, alias, account, and partition.                                                                                                                          |
| DATA-007 | Deny explicit KMS key policies so keys use AWS default account IAM delegation.                                                            | Resource Policy               | Implemented in `policies/data/denyExplicitKmsKeyPolicies.ts` for AWS and AWS Native KMS keys.                                                                             |
| DATA-008 | Deny KMS key deletion, disablement, imported material, external key stores, and grants to unknown principals.                             | Resource Policy, limited      | Current Policy cannot reliably authorize a deletion caused by removal from the desired graph. The policy can check only managed resources present in the desired program. |
| DATA-009 | Deny changes to protected log archives, audit buckets, trails, configuration recorders, and security findings.                            | Resource Policy               | Match protected resource identities from trusted profile configuration.                                                                                                   |
| DATA-010 | Require deletion protection for approved database and stateful resource classes where suitable.                                           | Resource Policy / remediation | Sandbox cleanup profiles can choose a different rule.                                                                                                                     |
| DATA-011 | Require backup and point-in-time recovery for approved stateful capability profiles.                                                      | Resource Policy / remediation | This is durability, not escape prevention.                                                                                                                                |
| DATA-012 | Deny snapshot and backup restore from unknown accounts or unapproved source ARNs.                                                         | Resource Policy               | Imported data can contain sensitive content or malicious images.                                                                                                          |
| DATA-013 | Deny export of database snapshots, logs, findings, or datasets to public or unapproved destinations.                                      | Resource Policy               | Check service-specific export tasks and destination properties.                                                                                                           |
| DATA-014 | Deny agent-selected secrets, parameters, and KMS aliases that collide with protected naming scopes.                                       | Resource Policy               | Use reserved prefixes for trusted infrastructure.                                                                                                                         |
| DATA-015 | Deny lifecycle rules that immediately remove protected logs, versions, or recovery data.                                                  | Resource Policy               | Apply a profile-defined minimum retention period.                                                                                                                         |
| DATA-016 | Require secret marking for sensitive Pulumi inputs and outputs where the SDK can identify them.                                           | Resource Policy, limited      | Secret marking prevents accidental display. It is not access control against agent-authored code.                                                                         |

# P1: destructive operations and protected resources

| ID       | Proposed rule                                                                             | Surface                       | Notes                                                                                      |
| -------- | ----------------------------------------------------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------ |
| LIFE-001 | Require `protect` on resources that match protected classes or identities.                | Resource Policy / remediation | Use this for infrastructure that an agent may update but must not delete or replace.       |
| LIFE-002 | Deny an explicit `deleteBeforeReplace` option for stateful or protected resource classes. | Resource Policy, limited      | The callback exposes the requested resource option but not a later replacement decision.   |
| LIFE-003 | Deny aliases and parent changes that can redirect protected resource identity.            | Resource Policy, limited      | Current resource options expose aliases and parent URNs but not every identity transition. |

# P1: commercial commitment and high-cost containment

| ID       | Proposed rule                                                                                                                      | Surface         | Notes                                                                              |
| -------- | ---------------------------------------------------------------------------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------- |
| COST-001 | Deny Marketplace subscriptions, private offers, and product acceptance.                                                            | Resource Policy | Maintain a versioned list of managed resource types that create these commitments. |
| COST-002 | Deny reserved instances, savings plans, reserved capacity, support-plan changes, and other long-term purchases.                    | Resource Policy | Use a versioned list of managed resource types that create these commitments.      |
| COST-003 | Deny domain registration and other renewable commercial commitments by default.                                                    | Resource Policy | Deny managed resource types that create or configure renewable commitments.        |
| COST-004 | Deny bare-metal, dedicated-host, GPU, accelerator, HPC, and other high-cost compute classes by default.                            | Resource Policy | Use an allowlist of instance and capacity types.                                   |
| COST-005 | Deny or cap NAT gateways, Transit Gateways, Network Firewall, Global Accelerator, and other high fixed-cost network resources.     | Resource Policy | The strict profile denies them.                                                    |
| COST-006 | Deny or cap EKS, OpenSearch, Redshift, EMR, SageMaker endpoints, Neptune, DocumentDB, MemoryDB, MSK, and similar managed clusters. | Resource Policy | Each allowed service needs size and count limits.                                  |
| COST-007 | Cap EC2 instance type, tenancy, and per-resource autoscaling maximum.                                                              | Resource Policy | Validate the size and capacity properties of each managed resource.                |
| COST-008 | Cap RDS and cache instance class, engine mode, node count, storage, IOPS, throughput, and backup retention.                        | Resource Policy | Deny unsupported or unknown classes.                                               |
| COST-009 | Cap block, file, object, backup, and database storage allocations.                                                                 | Resource Policy | Include maximum IOPS and throughput.                                               |
| COST-010 | Cap Lambda memory, ephemeral storage, timeout, provisioned concurrency, and reserved concurrency.                                  | Resource Policy | Validate only the configured per-resource capacity limits.                         |
| COST-011 | Cap serverless capacity settings for databases, containers, analytics, and inference.                                              | Resource Policy | Deny no-limit or unknown maximum settings.                                         |
| COST-012 | Cap desired, minimum, and maximum capacity for every autoscaling resource.                                                         | Resource Policy | Deny an autoscaler if the policy pack cannot understand its capacity fields.       |
| COST-013 | Deny multi-Region and global replication by default.                                                                               | Resource Policy | It increases cost and data-movement risk.                                          |
| COST-014 | Deny high-volume logging, tracing, metrics, and retention settings outside profile limits.                                         | Resource Policy | Also require enough logging for audit; use bounded ranges.                         |

---

# P2: resource metadata and ownership

| ID       | Proposed rule                                                                          | Surface                       | Notes                                                           |
| -------- | -------------------------------------------------------------------------------------- | ----------------------------- | --------------------------------------------------------------- |
| META-001 | Require a sandbox marker tag.                                                          | Resource Policy / remediation | Example: `pulumi.com/agent-sandbox=true`.                       |
| META-002 | Require owner, execution, stack, project, and Policy profile tags.                     | Resource Policy / remediation | Use trusted values, not agent-supplied identity claims.         |
| META-003 | Require a lease or expiry tag with a maximum duration.                                 | Resource Policy / remediation | Validate or remediate the tag value and maximum duration.       |
| META-004 | Prevent the agent from changing trusted ownership and execution tags.                  | Resource Policy               | Remediate them from trusted stack tags or policy configuration. |
| META-005 | Require tags on every AWS resource type that supports them.                            | Resource Policy / remediation | Keep a versioned exception list for resources without tags.     |
| META-006 | Require deterministic sandbox name prefixes or paths.                                  | Resource Policy               | Reserve protected production and control-plane namespaces.      |
| META-007 | Deny names and ARNs that match protected resource patterns.                            | Resource Policy               | The trusted profile supplies the patterns.                      |
| META-008 | Require a bounded retention period for logs, backups, snapshots, images, and versions. | Resource Policy / remediation | Balance audit needs and sandbox cost.                           |
| META-009 | Require resource descriptions to include the sandbox execution ID where supported.     | Resource Policy / remediation | This improves operator investigation.                           |

# P2: bounded service capabilities

Each service that moves from the deny-by-default set to the allowlist needs a capability specification. The specification should contain these rules where applicable.

| ID      | Proposed rule                                                                                | Surface                  | Notes                                                                         |
| ------- | -------------------------------------------------------------------------------------------- | ------------------------ | ----------------------------------------------------------------------------- |
| CAP-001 | List exact allowed Pulumi resource type tokens.                                              | Resource Policy          | Include provider major versions covered by the capability.                    |
| CAP-002 | List required, allowed, denied, and bounded properties for each type.                        | Resource Policy          | Deny unknown enum values and unsupported modes.                               |
| CAP-003 | List all IAM roles, actions, resources, and trust relationships that the capability can use. | Resource Policy          | No capability can grant itself more capability.                               |
| CAP-004 | List all network paths and public exposure that the capability can create.                   | Resource Policy          | Default to private and same-VPC access.                                       |
| CAP-005 | List all data destinations, replicas, shares, and encryption requirements.                   | Resource Policy          | Default to the approved account and Regions.                                  |
| CAP-006 | List all managed resources in the capability that can produce credential-like outputs.       | Resource Policy          | Deny each unsafe resource type or input form explicitly.                      |
| CAP-007 | Define per-resource cost and capacity limits.                                                | Resource Policy          | Reject unknown sizes and unbounded capacity properties.                       |
| CAP-008 | Define the resource inputs and options that are valid during create and update analysis.     | Resource Policy          | Cover every property form exposed to the resource callback.                   |
| CAP-009 | Define which values can be unknown during resource analysis.                                 | Resource Policy, limited | Deny a security-critical value when the callback cannot validate it.          |
| CAP-010 | Include positive, negative, bypass, unknown-value, replacement, and deletion tests.          | Test requirement         | Test both `pulumi-aws` and `aws-native` only when the capability claims both. |

Suggested first capability profiles:

1. **Private object storage**: S3 buckets with block-public-access, encryption, same-account policy, versioning, and bounded lifecycle rules.
2. **Private queueing**: SQS queues and dead-letter queues with encryption, same-account policies, and bounded retention.
3. **Private key-value storage**: DynamoDB with encryption, bounded capacity, point-in-time recovery, and no cross-account policy.
4. **Private serverless function**: Lambda only after IAM, code-source, invoke, network, egress, and concurrency rules exist.
5. **Private web service**: A later profile that combines approved compute, load balancing, DNS, certificates, WAF, and strict public ingress.

---

# P3: optional organization and best-practice rules

These rules improve quality but are not sufficient containment controls.

| ID       | Proposed rule                                                                       | Surface                       | Notes                                                                |
| -------- | ----------------------------------------------------------------------------------- | ----------------------------- | -------------------------------------------------------------------- |
| BEST-001 | Require approved encryption key classes.                                            | Resource Policy               | An organization can choose service-managed or customer-managed keys. |
| BEST-002 | Require service access logging.                                                     | Resource Policy / remediation | Use approved destinations and bounded retention.                     |
| BEST-003 | Require versioning for mutable object storage.                                      | Resource Policy / remediation | Apply lifecycle rules to bound cost.                                 |
| BEST-004 | Require database backup, maintenance, deletion-protection, and upgrade settings.    | Resource Policy               | Sandbox profiles can use shorter bounded periods.                    |
| BEST-005 | Require approved runtime and engine versions.                                       | Resource Policy               | Reject end-of-life versions.                                         |
| BEST-006 | Require multi-AZ only where availability is more important than sandbox cost.       | Resource Policy               | Do not make this a universal sandbox rule.                           |
| BEST-007 | Require WAF and access logs for approved public HTTP endpoints.                     | Resource Policy               | This is part of a public-web capability.                             |
| BEST-008 | Require least-privilege security-group references instead of CIDRs where practical. | Resource Policy               | Exact architecture can vary by capability.                           |
| BEST-009 | Require approved log groups instead of implicit unbounded log groups.               | Resource Policy               | Set retention and encryption explicitly.                             |
| BEST-010 | Deny deprecated, unsupported, or organization-prohibited AWS services and features. | Resource Policy               | Maintain this list separately from P0 escape controls.               |
| BEST-011 | Apply organization naming and tag conventions.                                      | Resource Policy / remediation | Trusted sandbox tags take precedence.                                |

---

# Implementation principles

1. Use deterministic code for mandatory rules. Do not use an LLM to make an authorization decision.
2. Prefer allowlists over denylists for packages, resource types, principals, actions, Regions, accounts, and expensive sizes.
3. Normalize IAM and resource policy documents before evaluation. Support object, JSON string, and provider-specific document forms.
4. Keep provider-specific adapters versioned and tested. Do not assume `pulumi-aws` and `aws-native` use the same type tokens or property shapes.
5. Report one stable rule ID in every violation.
6. Give a precise remediation message, but do not automatically remediate authority, identity, public access, or cross-account policy unless the result is unambiguous.
7. Use remediation for trusted tags and simple secure defaults such as public-access blocks or encryption only when it cannot change the user's intended trust boundary.
8. Fail closed for unsupported resource types and security-critical property forms in strict mode.
9. Provide an audit mode for inventory work, but never call audit mode a sandbox boundary.
10. Keep policy-profile exceptions narrow, typed, time-bounded where possible, and visible in violation messages and tests.
11. Test policy behavior against real Pulumi previews and updates. A unit test of a property function is not enough.
12. Use resource validation for mandatory pre-mutation checks. Do not replace it with final stack validation.

# Proposed implementation order

## Phase 1: minimum safe managed-resource gate

- EXEC-001 through EXEC-004: dynamic-resource, package, resource-type, and unknown-value checks.
- TARGET-002 through TARGET-005: AWS provider and target checks visible to resource callbacks.
- CRED-006: credential-producing resource and unsafe input-form denials.
- IAM-001, IAM-002, IAM-012, IAM-017, and IAM-019: strict or bounded IAM controls selected by the trusted policy profile.
- DATA-007 and INTEGRATION-001 through INTEGRATION-003: default KMS delegation and narrow service-to-service grants.
- ESCAPE-001 through ESCAPE-010: deny indirect provisioners and arbitrary compute.
- LIFE-001: require protection for configured protected resources.
- A small private S3, SQS, and DynamoDB capability set.

## Phase 2: bounded workload authority

- A normalized IAM policy and trust-policy evaluator.
- Bounded service roles.
- Approved Lambda and container capability profiles.
- Network isolation and egress rules.
- Public endpoint rules where explicitly enabled.
