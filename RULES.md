# Proposed rules for the Pulumi agent sandbox

## Status

This document is an inventory of rules for this TypeScript Pulumi policy pack. A rule remains proposed until its implementation is exported from `policies/index.ts` and it has unit tests.

## Security model

`SECURITY_MODEL.md` defines the trust boundaries, system assumptions, security objectives, and known limits for every rule in this inventory. Read it before adding, removing, or changing a rule.

These rules assume that a trusted Pulumi runner:

- keeps AWS credentials out of the agent sandbox and generated program process;
- exposes AWS access only to approved Pulumi provider processes;
- fixes the target credentials before agent code runs;
- attaches this mandatory policy pack to every preview and update;
- supplies policy configuration outside the agent-controlled workspace; and
- prevents the agent from changing providers, credentials, policy configuration, or runner controls.

If the agent can call AWS directly or change these controls, this policy pack is not a sufficient security boundary.

### Implemented rules

| Implementation                                             | Rule                                                              | Tests                                                           |
| ---------------------------------------------------------- | ----------------------------------------------------------------- | --------------------------------------------------------------- |
| `policies/exec/restrictResourcePackages.ts`                | `EXEC-002`: allow only `aws`, `awsx`, and `aws-native` packages   | `policies/exec/restrictResourcePackages.test.ts`                |
| `policies/resource/restrictResourceTypes.ts`               | `EXEC-003`: apply one reviewed decision to every resource type    | `policies/resource/restrictResourceTypes.test.ts`               |
| `policies/cred/denyCredentialProducingResources.ts`        | `CRED-006`: deny credential-producing property forms              | `policies/cred/denyCredentialProducingResources.test.ts`        |
| `policies/data/denyExplicitKmsKeyPolicies.ts`              | `DATA-007`: require default KMS IAM delegation                    | `policies/data/denyExplicitKmsKeyPolicies.test.ts`              |
| `policies/iam/requireBoundedIamResources.ts`               | `IAM-002`: require bounded sandbox IAM resources                  | `policies/iam/requireBoundedIamResources.test.ts`               |
| `policies/iam/restrictIamRoleTrust.ts`                     | `IAM-012`: restrict IAM role trust to services                    | `policies/iam/restrictIamRoleTrust.test.ts`                     |
| `policies/iam/denyUnsupportedResourcePolicies.ts`          | `IAM-017`: deny unsupported resource-policy grants                | `policies/iam/denyUnsupportedResourcePolicies.test.ts`          |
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

The repository has one policy posture. Every resource type has one source-controlled allow or deny decision. Unknown types fail closed until the checked-in provider inventory and decision logic are reviewed and updated. Policy configuration cannot enable a denied type.

`policies/resource/deferredServiceNames.ts` temporarily denies services that need service-specific controls before safe use. A deferred service remains denied until its public-access, cross-account, IAM, data-source, network, and cost rules are implemented and tested. Policy configuration cannot enable a deferred service.

## Scope

Include a rule in this inventory only when this repository can implement or test it with the current Pulumi Policy SDK. Mark a rule as limited when resource callbacks expose only part of the information needed for the check.

## Terms

- **Agent sandbox**: The untrusted agent, program, language runtime, local components, dependencies, and writable workspace.
- **Managed-resource gate**: Per-resource Pulumi Policy analysis of resource inputs and options before a create or update operation.
- **Capability**: Permission to provision a defined set of resource types with defined property constraints.
- **Escape path**: A managed resource that can produce credentials, delegate authority, provision hidden child resources, or perform unreviewed AWS actions.

## Priority

| Priority | Meaning                                                                                                                           |
| -------- | --------------------------------------------------------------------------------------------------------------------------------- |
| **P0**   | Required for the mandatory resource-policy posture. Prevents a direct authority or containment escape through a managed resource. |
| **P1**   | Required for a generally useful shared sandbox. Contains network, data, lifecycle-option, and high-cost risk.                     |
| **P2**   | Recommended for metadata, ownership, cost hygiene, auditability, and safe defaults.                                               |
| **P3**   | Optional organization controls and security best practices implemented as resource policies.                                      |

## Enforcement surfaces

| Surface                           | Meaning                                                                                                                      |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| **Resource Policy**               | Can be implemented with a mandatory per-resource Pulumi policy using resource inputs or options exposed by the current SDK.  |
| **Resource Policy, limited**      | Can check only the part of the rule exposed to current resource callbacks. The rule and its tests must state the limitation. |
| **Resource Policy / remediation** | Can validate the resource and can apply an unambiguous remediation through the current SDK.                                  |
| **Test requirement**              | Applies to this repository's policy unit or integration tests.                                                               |

---

# P0: execution integrity and bypass prevention

| ID       | Proposed rule                                                     | Surface                  | Notes                                                                                                                                                                                                                           |
| -------- | ----------------------------------------------------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| EXEC-002 | Deny unknown provider and resource packages.                      | Resource Policy          | Implemented in `policies/exec/restrictResourcePackages.ts` with the fixed `aws`, `awsx`, and `aws-native` package allowlist.                                                                                                    |
| EXEC-003 | Apply one reviewed allow or deny decision to every resource type. | Resource Policy          | Implemented in `policies/resource/restrictResourceTypes.ts`; dynamic providers, credential producers, unsupported IAM, account administration, indirect provisioning, protected network links, and commitments are denied here. |
| EXEC-004 | Treat unresolvable security-critical inputs as denied.            | Resource Policy, limited | The implementation needs a clear preview rule because normal preview values can be unknown. The update must not proceed with an unvalidated account, principal, policy, Region, size, or public-access value.                   |

## P0: target and provider properties

A resource callback can inspect the associated provider identity and properties when the Policy SDK supplies them. Deny the resource when a required provider property is absent, unknown, or unsupported.

| ID         | Proposed rule                                                 | Surface         | Notes                                                                                                                                                                                                |
| ---------- | ------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TARGET-002 | Require approved provider and resource Regions.               | Resource Policy | Implemented in `policies/target/requireApprovedAwsRegions.ts`: providers use `us-east-2`; resources inherit it or use it explicitly, with narrow `us-east-1` exceptions.                             |
| TARGET-003 | Require AWS credentials to come from the process environment. | Resource Policy | Implemented in `policies/target/requireEnvironmentAwsCredentials.ts`; deny provider static keys, tokens, profiles, credential files, role assumption, web identity, and metadata endpoint selection. |
| TARGET-004 | Deny custom AWS service endpoints.                            | Resource Policy | Implemented in `policies/target/denyCustomAwsServiceEndpoints.ts`; denies the `endpoints` provider property for `pulumi-aws` and `aws-native`.                                                       |
| TARGET-005 | Deny insecure transport and TLS bypass settings.              | Resource Policy | This includes insecure endpoint and certificate validation options.                                                                                                                                  |

`TARGET-002` allows `us-east-1` for ACM certificate resources because CloudFront viewer certificates must be in that Region, and for WAFv2 resources whose `scope` is `CLOUDFRONT` because AWS requires the `us-east-1` endpoint. See the [CloudFront certificate Region requirement](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html#https-requirements-aws-region) and the [AWS WAF endpoint requirement](https://docs.aws.amazon.com/waf/latest/APIReference/Welcome.html).

`TARGET-003` expects the trusted runner to supply `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` to approved provider processes through a controlled environment. Pulumi ESC is one possible credential source; it is not required. See [Dynamically generate credentials via Pulumi ESC](https://www.pulumi.com/registry/packages/aws/installation-configuration/#dynamically-generate-credentials-via-pulumi-esc).

`TARGET-003` can prove only that prohibited authentication properties are absent from managed provider inputs. It cannot inspect the provider process environment or prove that the runner isolated credentials correctly. The runner must keep credentials out of the agent and generated program processes, remove other AWS credential sources, and prevent fallback to workload metadata credentials.

## P0: credential creation and disclosure

| ID       | Proposed rule                                                                                                          | Surface         | Notes                                                                                                                                                                                                                        |
| -------- | ---------------------------------------------------------------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CRED-006 | Deny input forms on allowed resource types that create or expose agent-usable credentials, private keys, or passwords. | Resource Policy | Implemented in `policies/cred/denyCredentialProducingResources.ts` for secret generation, EC2 password retrieval, and generated AWS Native EC2 key material. Unconditionally unsafe resource types are denied by `EXEC-003`. |

IAM rules own IAM users, identity providers, signing certificates, and protected execution identities. Data and network rules own public or cross-account delivery paths. Pulumi secret marking does not make a credential safe from the untrusted program because the program can consume a secret output.

## P0: IAM and authority escalation

The policy permits only the IAM resource types supported by the bounded IAM implementation. `EXEC-003` denies all other IAM, Organizations, and account-administration resource types. A trusted AWS permissions boundary limits the effective authority of allowed roles and policies.

| ID      | Proposed rule                                                                          | Surface                       | Notes                                                                                                                                     |
| ------- | -------------------------------------------------------------------------------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| IAM-002 | Validate sandbox IAM identities and attach the trusted permissions boundary.           | Resource Policy / remediation | Implemented in `policies/iam/requireBoundedIamResources.ts`; requires exact trusted boundary, name prefix, and path prefix configuration. |
| IAM-012 | Restrict role trust to exact approved AWS service principals and `sts:AssumeRole`.     | Resource Policy               | Implemented in `policies/iam/restrictIamRoleTrust.ts`; AWS and federated principals are not supported.                                    |
| IAM-017 | Deny resource-policy grants that are not owned by a narrow supported integration rule. | Resource Policy               | Implemented in `policies/iam/denyUnsupportedResourcePolicies.ts`; also denies unsupported Lambda permission principals.                   |

The trusted runner must prevent the agent and generated program from making direct AWS API calls. `IAM-002` still requires the exact permissions boundary because agent-authored workloads can receive role credentials and make AWS calls after deployment. Treat the complete boundary as authority available to arbitrary workload code. It must remain safe if a workload extracts and discloses its temporary credentials.

Every workload role reference must depend on a bounded role declared in the same stack. This relationship requires stack validation through the role property's Pulumi dependencies; an unknown ARN alone is not sufficient. Role trust uses one exact configured allowlist of AWS service principals for all roles. It does not need to match each workload type to a different trust principal.

Pulumi policies must also prevent the agent from managing the trusted boundary or protected control-plane identities through declared resources. Restrictions on the runner's AWS identity are useful defense in depth when the user can configure them, but this project does not assume that the user can change those permissions.

## P0: supported service integrations

| ID              | Proposed rule                                                             | Surface         | Notes                                                                                                      |
| --------------- | ------------------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------- |
| INTEGRATION-001 | Allow S3 to invoke Lambda only from a same-account sandbox bucket.        | Resource Policy | Requires exact action, S3 principal, source account, bucket ARN, and sandbox function naming scope.        |
| INTEGRATION-002 | Allow EventBridge to invoke Lambda only from a same-account sandbox rule. | Resource Policy | Requires exact action, EventBridge principal, source account, rule ARN, and sandbox function naming scope. |
| INTEGRATION-003 | Allow SNS to send to SQS only from a same-account sandbox topic.          | Resource Policy | Requires exact action, SNS principal, source account, topic ARN, queue ARN, and queue target.              |

All other resource-policy principal grants are denied by `IAM-017`. The integration rules require trusted `sandboxAccountId` and `sandboxNamePrefix` configuration.

## P0: indirect provisioning and executable workloads

Indirect provisioning resources can create child resources or perform AWS actions that Policy cannot inspect. `EXEC-003` is the only policy that denies these resource types. Its source-controlled decision inventory denies CloudFormation, Service Catalog, SSM automation, build and deployment systems, Step Functions, Bedrock agents, and unknown generic provisioning resources.

Compute workloads are allowed to run arbitrary agent-authored code. Public workload ingress and unrestricted Internet egress are accepted by the security model. Compute policies enforce properties, same-stack bounded role relationships, and service-specific capacity limits. They do not repeat the resource-type admission decision or approve workload code.

| ID         | Proposed rule                                                                                                               | Surface                            | Notes                                                                                                                                    |
| ---------- | --------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| ESCAPE-005 | Require allowed Lambda workloads to use a same-stack bounded role and bounded memory, timeout, storage, and concurrency.    | Resource Policy / Stack Validation | Inline and packaged agent-authored code is allowed.                                                                                      |
| ESCAPE-006 | Deny EC2 instance profiles by default and bound instance type, storage, and autoscaling capacity.                           | Resource Policy / Stack Validation | Platform services such as ECS on EC2, EKS nodes, and EMR can have reviewed same-stack bounded-role rules.                                |
| ESCAPE-007 | Require allowed ECS, EKS, Batch, App Runner, and similar platform roles to be same-stack bounded roles, and bound capacity. | Resource Policy / Stack Validation | ECS task and execution roles are separate dependencies and both must pass validation when configured or required.                        |
| ESCAPE-008 | Deny EventBridge targets, scheduler targets, and API integration forms that can call unapproved AWS actions.                | Resource Policy                    | The resource types remain allowed because reviewed service-to-service forms use the same types.                                          |
| ESCAPE-011 | Require every workload role property to depend on a bounded IAM role declared in the same stack.                            | Stack Validation                   | Follow `propertyDependencies`; unknown role values without an IAM role dependency are denied.                                            |
| ESCAPE-012 | Deny protected or cross-account private artifact sources.                                                                   | Resource Policy                    | Arbitrary agent-authored code, user data, mutable tags, and sandbox artifacts are allowed.                                               |
| ESCAPE-013 | Deny privileged containers, host networking, host PID/IPC, host paths, Docker sockets, and broad Linux capabilities.        | Resource Policy                    | Apply to ECS, EKS, Batch, and related services.                                                                                          |
| ESCAPE-014 | Require no EC2 instance profile or secure IMDS settings for an explicit platform-role use.                                  | Resource Policy, limited           | Require IMDSv2 when metadata credentials are enabled; this does not stop agent-authored code from intentionally reading its credentials. |

---

# P1: network and exposure containment

`EXEC-003` owns unconditional type denials for Direct Connect, Network Manager, Transit Gateway, VPC peering, VPN, Client VPN, and AWS RAM resources. The `NET` rules below validate security-critical properties on resource types that remain allowed.

| ID      | Proposed rule                                                                                                                         | Surface                            | Notes                                                                                                                                                                                                                                                                                                                                                    |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| NET-001 | Allow public workload ingress while requiring valid, explicit protocols and port ranges.                                              | Resource Policy                    | Public ingress is an accepted sandbox capability; reject malformed and unintended all-protocol forms.                                                                                                                                                                                                                                                    |
| NET-002 | Bound public listener protocols and port ranges.                                                                                      | Resource Policy                    | Public load balancers and workload entry points are allowed.                                                                                                                                                                                                                                                                                             |
| NET-003 | Deny changes to protected or pre-existing default security groups.                                                                    | Resource Policy                    | Prefer dedicated security groups created for the reproduction.                                                                                                                                                                                                                                                                                           |
| NET-004 | Allow public IP assignment for approved compute resources.                                                                            | Resource Policy                    | The account suitability requirements accept public workload networking.                                                                                                                                                                                                                                                                                  |
| NET-005 | Allow public-facing load balancers with bounded listeners, targets, and capacity.                                                     | Resource Policy                    | Apply TLS requirements when HTTPS is configured.                                                                                                                                                                                                                                                                                                         |
| NET-006 | Deny public administrative and data-service endpoints unless a service-specific capability allows them.                               | Resource Policy                    | Public compute entry points do not imply public databases, caches, search services, or management APIs.                                                                                                                                                                                                                                                  |
| NET-010 | Deny PrivateLink endpoint services exposed to unknown principals.                                                                     | Resource Policy                    | Interface endpoints used as clients can be separately allowed.                                                                                                                                                                                                                                                                                           |
| NET-011 | Deny VPC endpoint policies that grant broad or cross-account access.                                                                  | Resource Policy                    | Apply normalized IAM policy checks.                                                                                                                                                                                                                                                                                                                      |
| NET-012 | Restrict Route 53 to records in trusted existing zones or zones created in the same stack.                                            | Resource Policy / Stack Validation | `EXEC-003` allows only individual records and new public or private hosted zones. Existing zone IDs must come from trusted configuration. Private-zone VPC associations must stay within the sandbox. Domain registration, Resolver, Profiles, recovery controls, traffic policies, DNSSEC, delegation sets, and exclusive-record management are denied. |
| NET-013 | Allow CloudFront, Global Accelerator, API Gateway, function URLs, and other public compute entry points with service-specific bounds. | Resource Policy                    | Public entry points are accepted; public data and administrative endpoints remain separate controls.                                                                                                                                                                                                                                                     |
| NET-014 | Require TLS for approved public listeners and endpoints.                                                                              | Resource Policy                    | Enforce current minimum protocol versions and approved certificates.                                                                                                                                                                                                                                                                                     |
| NET-015 | Deny certificates for unapproved domains and private CAs.                                                                             | Resource Policy                    | Certificate requests can affect domain control and incur cost.                                                                                                                                                                                                                                                                                           |
| NET-016 | Deny security-group references to unknown VPCs, accounts, and security groups.                                                        | Resource Policy                    | Exact same-stack references can be allowed.                                                                                                                                                                                                                                                                                                              |
| NET-017 | Allow unrestricted Internet egress while denying declared routes to protected networks.                                               | Resource Policy, limited           | Existing account connectivity cannot be discovered or proven safe by Policy.                                                                                                                                                                                                                                                                             |
| NET-018 | Deny flow-log and network-log delivery to unapproved destinations.                                                                    | Resource Policy                    | Logs can contain sensitive network metadata.                                                                                                                                                                                                                                                                                                             |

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
| DATA-009 | Deny changes to protected log archives, audit buckets, trails, configuration recorders, and security findings.                            | Resource Policy               | Match protected resource identities from trusted policy configuration.                                                                                                    |
| DATA-010 | Require deletion protection for approved database and stateful resource classes where suitable.                                           | Resource Policy / remediation | Choose one fixed sandbox deletion-protection decision per resource form.                                                                                                  |
| DATA-011 | Require backup and point-in-time recovery for approved stateful resource types.                                                           | Resource Policy / remediation | This is durability, not escape prevention.                                                                                                                                |
| DATA-012 | Deny snapshot and backup restore from unknown accounts or unapproved source ARNs.                                                         | Resource Policy               | Imported data can contain sensitive content or malicious images.                                                                                                          |
| DATA-013 | Deny export of database snapshots, logs, findings, or datasets to public or unapproved destinations.                                      | Resource Policy               | Check service-specific export tasks and destination properties.                                                                                                           |
| DATA-014 | Deny agent-selected secrets, parameters, and KMS aliases that collide with protected naming scopes.                                       | Resource Policy               | Use reserved prefixes for trusted infrastructure.                                                                                                                         |
| DATA-015 | Deny lifecycle rules that immediately remove protected logs, versions, or recovery data.                                                  | Resource Policy               | Apply a configured minimum retention period.                                                                                                                              |
| DATA-016 | Require secret marking for sensitive Pulumi inputs and outputs where the SDK can identify them.                                           | Resource Policy, limited      | Secret marking prevents accidental display. It is not access control against agent-authored code.                                                                         |

# P1: destructive operations and protected resources

| ID       | Proposed rule                                                                             | Surface                       | Notes                                                                                      |
| -------- | ----------------------------------------------------------------------------------------- | ----------------------------- | ------------------------------------------------------------------------------------------ |
| LIFE-001 | Require `protect` on resources that match protected classes or identities.                | Resource Policy / remediation | Use this for infrastructure that an agent may update but must not delete or replace.       |
| LIFE-002 | Deny an explicit `deleteBeforeReplace` option for stateful or protected resource classes. | Resource Policy, limited      | The callback exposes the requested resource option but not a later replacement decision.   |
| LIFE-003 | Deny aliases and parent changes that can redirect protected resource identity.            | Resource Policy, limited      | Current resource options expose aliases and parent URNs but not every identity transition. |

# P1: commercial commitment and high-cost containment

`EXEC-003` owns unconditional type denials for reviewed reserved-capacity, Savings Plans, dedicated-host, Shield subscription, and domain-registration resources. The `COST` rules below validate size and capacity properties on allowed resource types.

| ID       | Proposed rule                                                                                                                                   | Surface         | Notes                                                                                   |
| -------- | ----------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | --------------------------------------------------------------------------------------- |
| COST-004 | Deny bare-metal, dedicated-host, GPU, accelerator, HPC, and other high-cost compute classes by default.                                         | Resource Policy | Use an allowlist of instance and capacity types.                                        |
| COST-005 | Deny or cap NAT gateways, Network Firewall, Global Accelerator, and other high fixed-cost network resources.                                    | Resource Policy | `EXEC-003` already denies all Transit Gateway resource types.                           |
| COST-006 | Deny or cap managed clusters, fleets, and environments, including EKS, GameLift, MSK, MWAA, OpenSearch, Redshift, EMR, and SageMaker endpoints. | Resource Policy | Each allowed service needs instance, size, count, and runtime limits.                   |
| COST-007 | Cap EC2 instance type, tenancy, and per-resource autoscaling maximum.                                                                           | Resource Policy | Validate the size and capacity properties of each managed resource.                     |
| COST-008 | Cap database and cache instance class, engine mode, node count, storage, IOPS, throughput, and backup retention.                                | Resource Policy | Cover DAX, DocumentDB, MemoryDB, Neptune, RDS, and Timestream for InfluxDB.             |
| COST-009 | Cap block, file, object, backup, and database storage allocations.                                                                              | Resource Policy | Cover FSx and include maximum IOPS and throughput.                                      |
| COST-010 | Cap Lambda memory, ephemeral storage, timeout, provisioned concurrency, and reserved concurrency.                                               | Resource Policy | Validate only the configured per-resource capacity limits.                              |
| COST-011 | Cap serverless capacity settings for databases, containers, analytics, and inference.                                                           | Resource Policy | Cover DocumentDB Elastic, Neptune Analytics, and Redshift Serverless maximum capacity.  |
| COST-012 | Cap desired, minimum, and maximum capacity for every autoscaling, fleet, and streaming resource.                                                | Resource Policy | Cover GameLift fleets and streams; deny resources with unknown or unsupported capacity. |
| COST-013 | Deny multi-Region and global replication by default.                                                                                            | Resource Policy | It increases cost and data-movement risk.                                               |
| COST-014 | Deny high-volume logging, tracing, metrics, and retention settings outside configured limits.                                                   | Resource Policy | Also require enough logging for audit; use bounded ranges.                              |

The unimplemented cost rules explicitly track these currently reviewed service modules:

| Service modules                       | Planned rule              |
| ------------------------------------- | ------------------------- |
| `globalaccelerator`                   | `COST-005`                |
| `gamelift`, `gameliftstreams`, `msk`  | `COST-006` and `COST-012` |
| `mwaa`, `redshift`                    | `COST-006`                |
| `dax`, `docdb`, `memorydb`, `neptune` | `COST-008`                |
| `timestreaminfluxdb`                  | `COST-008` and `COST-009` |
| `fsx`                                 | `COST-009`                |
| `docdbelastic`, `neptunegraph`        | `COST-009` and `COST-011` |
| `redshiftserverless`                  | `COST-009` and `COST-011` |

These entries record future property-level controls. Cost alone does not place a service in `deferredServiceNames.ts` or make it denied. No cost limit is currently enforced.

---

# P2: resource metadata and ownership

| ID       | Proposed rule                                                                          | Surface                       | Notes                                                           |
| -------- | -------------------------------------------------------------------------------------- | ----------------------------- | --------------------------------------------------------------- |
| META-001 | Require a sandbox marker tag.                                                          | Resource Policy / remediation | Example: `pulumi.com/agent-sandbox=true`.                       |
| META-002 | Require owner, execution, stack, project, and policy-pack tags.                        | Resource Policy / remediation | Use trusted values, not agent-supplied identity claims.         |
| META-003 | Require a lease or expiry tag with a maximum duration.                                 | Resource Policy / remediation | Validate or remediate the tag value and maximum duration.       |
| META-004 | Prevent the agent from changing trusted ownership and execution tags.                  | Resource Policy               | Remediate them from trusted stack tags or policy configuration. |
| META-005 | Require tags on every AWS resource type that supports them.                            | Resource Policy / remediation | Keep a versioned exception list for resources without tags.     |
| META-006 | Require deterministic sandbox name prefixes or paths.                                  | Resource Policy               | Reserve protected production and control-plane namespaces.      |
| META-007 | Deny names and ARNs that match protected resource patterns.                            | Resource Policy               | Trusted policy configuration supplies the patterns.             |
| META-008 | Require a bounded retention period for logs, backups, snapshots, images, and versions. | Resource Policy / remediation | Balance audit needs and sandbox cost.                           |
| META-009 | Require resource descriptions to include the sandbox execution ID where supported.     | Resource Policy / remediation | This improves operator investigation.                           |

# P2: bounded service controls

`EXEC-003` contains the single source-controlled resource-type decision. Each allowed service still needs property and relationship controls where its schema exposes security-critical behavior.

| ID      | Proposed rule                                                                                | Surface                  | Notes                                                                         |
| ------- | -------------------------------------------------------------------------------------------- | ------------------------ | ----------------------------------------------------------------------------- |
| CAP-002 | List required, allowed, denied, and bounded properties for each type.                        | Resource Policy          | Deny unknown enum values and unsupported modes.                               |
| CAP-003 | List all IAM roles, actions, resources, and trust relationships that the capability can use. | Resource Policy          | No capability can grant itself more capability.                               |
| CAP-004 | List all network paths and public exposure that the capability can create.                   | Resource Policy          | Default to private and same-VPC access.                                       |
| CAP-005 | List all data destinations, replicas, shares, and encryption requirements.                   | Resource Policy          | Default to the approved account and Regions.                                  |
| CAP-006 | List all managed resources in the capability that can produce credential-like outputs.       | Resource Policy          | Deny each unsafe resource type or input form explicitly.                      |
| CAP-007 | Define per-resource cost and capacity limits.                                                | Resource Policy          | Reject unknown sizes and unbounded capacity properties.                       |
| CAP-008 | Define the resource inputs and options that are valid during create and update analysis.     | Resource Policy          | Cover every property form exposed to the resource callback.                   |
| CAP-009 | Define which values can be unknown during resource analysis.                                 | Resource Policy, limited | Deny a security-critical value when the callback cannot validate it.          |
| CAP-010 | Include positive, negative, bypass, unknown-value, replacement, and deletion tests.          | Test requirement         | Test both `pulumi-aws` and `aws-native` only when the capability claims both. |

Suggested first service-control groups:

1. **Object storage**: S3 buckets with block-public-access, encryption, same-account policy, versioning, and bounded lifecycle rules.
2. **Queueing**: SQS queues and dead-letter queues with encryption, same-account policies, and bounded retention.
3. **Key-value storage**: DynamoDB with encryption, bounded capacity, point-in-time recovery, and no cross-account policy.
4. **Serverless function**: Lambda with same-stack bounded roles, invocation controls, and concurrency limits.
5. **Public web service**: Approved compute, load balancing, DNS, certificates, WAF, bounded public ingress, and capacity limits.

---

# P3: optional organization and best-practice rules

These rules improve quality but are not sufficient containment controls.

| ID       | Proposed rule                                                                       | Surface                       | Notes                                                                |
| -------- | ----------------------------------------------------------------------------------- | ----------------------------- | -------------------------------------------------------------------- |
| BEST-001 | Require approved encryption key classes.                                            | Resource Policy               | An organization can choose service-managed or customer-managed keys. |
| BEST-002 | Require service access logging.                                                     | Resource Policy / remediation | Use approved destinations and bounded retention.                     |
| BEST-003 | Require versioning for mutable object storage.                                      | Resource Policy / remediation | Apply lifecycle rules to bound cost.                                 |
| BEST-004 | Require database backup, maintenance, deletion-protection, and upgrade settings.    | Resource Policy               | Trusted limits can use shorter bounded periods for the sandbox.      |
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
8. Fail closed for unsupported resource types and security-critical property forms.
9. Do not add runtime modes or configuration that can enable a source-denied resource type.
10. Test policy behavior against real Pulumi previews and updates. A unit test of a property function is not enough.
11. Use resource validation for checks on one resource. Use stack validation when a rule must prove a same-stack dependency, and keep independent per-resource checks where possible.

# Proposed implementation order

## Phase 1: minimum safe managed-resource gate

- EXEC-002 and EXEC-003: fixed package admission and one reviewed resource-type decision inventory.
- EXEC-004: unknown security-critical value behavior.
- TARGET-002 through TARGET-005: AWS provider and target checks visible to resource callbacks.
- CRED-006: unsafe credential-producing input forms on allowed types.
- IAM-002, IAM-012, and IAM-017: bounded IAM properties, trust, and resource policies.
- DATA-007 and INTEGRATION-001 through INTEGRATION-003: default KMS delegation and narrow service-to-service grants.
- ESCAPE-005 through ESCAPE-008 and ESCAPE-011: allowed compute and integrations with same-stack bounded roles and capacity limits.
- LIFE-001: require protection for configured protected resources.
- Initial S3, SQS, and DynamoDB property controls.

## Phase 2: bounded workload authority

- A normalized IAM policy and trust-policy evaluator.
- Same-stack bounded workload roles.
- Lambda, EC2, and container capacity controls.
- Denials for protected network connectivity and unsupported cross-account sharing.
- Public workload endpoint rules with service-specific bounds.
