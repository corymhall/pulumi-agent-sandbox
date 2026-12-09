# Proposed rules for the Pulumi agent sandbox

## Status

This document is an inventory of rules for the TypeScript Pulumi policy pack in `policy/`. A rule remains proposed until its implementation is exported from `policy/policies/index.ts` and it has unit tests.

## Security model

These rules assume that a trusted Pulumi runner:

- keeps AWS credentials out of the agent sandbox and generated program process;
- exposes AWS access only to approved Pulumi provider processes;
- fixes the target credentials before agent code runs;
- attaches this mandatory policy pack to every preview and update;
- supplies policy configuration outside the agent-controlled workspace; and
- prevents the agent from changing providers, credentials, policy configuration, or runner controls.

If the agent can call AWS directly or change these controls, this policy pack is not a sufficient security boundary.

### Implemented rules

| Implementation                                             | Rule                                                                                                                  | Tests                                                           |
| ---------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------- |
| `policy/policies/exec/restrictResourcePackages.ts`                | `EXEC-002`: allow only `aws`, `awsx`, and `aws-native` packages                                                       | `policy/policies/exec/restrictResourcePackages.test.ts`                |
| `policy/policies/resource/restrictResourceTypes.ts`               | `EXEC-003`: enforce default-deny admission using `approvedResourceTypes` and permanent denials, including `NET-001`   | `policy/policies/resource/restrictResourceTypes.test.ts`               |
| `policy/policies/cred/denyCredentialProducingResources.ts`        | `CRED-006`: deny credential-producing property forms                                                                  | `policy/policies/cred/denyCredentialProducingResources.test.ts`        |
| `policy/policies/escape/requireSameStackWorkloadRoles.ts`         | `ESCAPE-011`: require same-stack bounded IAM roles for workload roles, instance profiles, and role policy attachments | `policy/policies/escape/requireSameStackWorkloadRoles.test.ts`         |
| `policy/policies/iam/requireBoundedIamResources.ts`               | `IAM-002`: attach trusted permissions boundary and validate optional IAM prefixes                                     | `policy/policies/iam/requireBoundedIamResources.test.ts`               |
| `policy/policies/iam/restrictIamRoleTrust.ts`                     | `IAM-012`: restrict IAM role trust to services                                                                        | `policy/policies/iam/restrictIamRoleTrust.test.ts`                     |
| `policy/policies/iam/denyUnsupportedResourcePolicies.ts`          | `IAM-017`: deny unsupported resource-policy grants                                                                    | `policy/policies/iam/denyUnsupportedResourcePolicies.test.ts`          |
| `policy/policies/integration/allowS3LambdaInvocation.ts`          | `INTEGRATION-001`: allow bounded S3-to-Lambda invocation                                                              | `policy/policies/integration/allowS3LambdaInvocation.test.ts`          |
| `policy/policies/integration/allowEventBridgeLambdaInvocation.ts` | `INTEGRATION-002`: allow bounded EventBridge-to-Lambda invocation                                                     | `policy/policies/integration/allowEventBridgeLambdaInvocation.test.ts` |
| `policy/policies/integration/allowSnsSqsDelivery.ts`              | `INTEGRATION-003`: allow bounded SNS-to-SQS delivery                                                                  | `policy/policies/integration/allowSnsSqsDelivery.test.ts`              |
| `policy/policies/target/requireApprovedAwsRegions.ts`             | `TARGET-002`: require approved AWS Regions (`us-east-2`, `us-west-2`, `us-east-1`)                                    | `policy/policies/target/requireApprovedAwsRegions.test.ts`             |
| `policy/policies/target/requireEnvironmentAwsCredentials.ts`      | `TARGET-003`: prohibit provider authentication inputs                                                                 | `policy/policies/target/requireEnvironmentAwsCredentials.test.ts`      |
| `policy/policies/target/denyCustomAwsServiceEndpoints.ts`         | `TARGET-004`: deny custom AWS service endpoints and HTTP proxy/TLS overrides                                          | `policy/policies/target/denyCustomAwsServiceEndpoints.test.ts`         |

## Security objective

Restrict the AWS managed resources that an untrusted agent can request through Pulumi. Resource policies in this repository inspect resource inputs and options that the Pulumi Policy SDK exposes before create or update operations.

The rules aim to prevent managed resources from:

- selecting credentials or service endpoints outside the trusted runner configuration;
- producing durable credentials or delegating authority outside the trusted permissions boundary;
- connecting the sandbox to private or protected networks;
- creating commercial commitments or unacceptable cost; or
- using a resource type or relevant property form that the policy pack cannot classify.

`TARGET-002` keeps resources in approved Regions so operators can find, monitor, and clean them up. It is an operational containment rule, not an AWS authority boundary.

The repository enforces default-deny admission for managed resource types. Only resource types explicitly allowlisted in `policy/policies/resource/approvedResourceTypes.ts` are permitted; permanently denied resource types are rejected outright, and unreviewed types fail closed with a prompt to request human review. Policy configuration cannot enable an unreviewed or denied type.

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
| **P1**   | Prevents protected network connectivity, commercial commitments, and unacceptable cost.                                           |
| **P2**   | Tracks resource-property reviews needed to find additional authority, network, and cost controls.                                 |

## Enforcement surfaces

| Surface                           | Meaning                                                                                                                      |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| **Resource Policy**               | Can be implemented with a mandatory per-resource Pulumi policy using resource inputs or options exposed by the current SDK.  |
| **Resource Policy, limited**      | Can check only the part of the rule exposed to current resource callbacks. The rule and its tests must state the limitation. |
| **Resource Policy / remediation** | Can validate the resource and can apply an unambiguous remediation through the current SDK.                                  |
| **Test requirement**              | Applies to this repository's policy unit or integration tests.                                                               |

---

# P0: execution integrity and bypass prevention

| ID       | Proposed rule                                                                             | Surface         | Notes                                                                                                                                                                                                                                                                                                                               |
| -------- | ----------------------------------------------------------------------------------------- | --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| EXEC-002 | Deny unknown provider and resource packages.                                              | Resource Policy | Implemented in `policy/policies/exec/restrictResourcePackages.ts` with the fixed `aws`, `awsx`, and `aws-native` package allowlist.                                                                                                                                                                                                        |
| EXEC-003 | Enforce default-deny admission with an explicit reviewed allowlist and permanent denials. | Resource Policy | Implemented in `policy/policies/resource/restrictResourceTypes.ts` and `policy/policies/resource/approvedResourceTypes.ts`; unreviewed types ask for user review, while dynamic providers, credential producers, unsupported IAM, account administration, indirect provisioning, protected network links, and commitments are permanently denied. |

## P0: target and provider properties

A resource callback can inspect the associated provider identity and properties when the Policy SDK supplies them. Deny the resource when a required provider property is absent or unsupported. If a security-critical property is unknown during preview, let the Policy SDK defer the check until the update instead of reporting a violation solely because the value is unknown.

| ID         | Proposed rule                                                 | Surface         | Notes                                                                                                                                                                                                                     |
| ---------- | ------------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TARGET-002 | Require approved provider and resource Regions.               | Resource Policy | Implemented in `policy/policies/target/requireApprovedAwsRegions.ts`: restricts providers, resource Region overrides, and DynamoDB multi-Region replicas/witnesses to `us-east-2`, `us-west-2`, and `us-east-1`.                 |
| TARGET-003 | Require AWS credentials to come from the process environment. | Resource Policy | Implemented in `policy/policies/target/requireEnvironmentAwsCredentials.ts`; deny provider static keys, tokens, profiles, credential files, role assumption, web identity, and metadata endpoint selection.                      |
| TARGET-004 | Deny custom AWS service endpoints and transport overrides.    | Resource Policy | Implemented in `policy/policies/target/denyCustomAwsServiceEndpoints.ts`; denies `endpoints`, `httpProxy`, `httpsProxy`, `noProxy`, `customCaBundle`, and `insecure` for `aws`, and `endpoints` and `insecure` for `aws-native`. |

`TARGET-002` permits `us-east-2`, `us-west-2`, and `us-east-1` across both `aws` and `aws-native` providers and resources (including DynamoDB Global Table `replicas[].regionName` and `globalTableWitness.regionName`), which supports regional triage reproductions as well as global CloudFront WAFv2 Web ACLs in `us-east-1`.

`TARGET-003` expects the trusted runner to supply `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and `AWS_SESSION_TOKEN` to approved provider processes through a controlled environment. Pulumi ESC is one possible credential source; it is not required. See [Dynamically generate credentials via Pulumi ESC](https://www.pulumi.com/registry/packages/aws/installation-configuration/#dynamically-generate-credentials-via-pulumi-esc).

`TARGET-003` can prove only that prohibited authentication properties are absent from managed provider inputs. It cannot inspect the provider process environment or prove that the runner isolated credentials correctly. The runner must keep credentials out of the agent and generated program processes, remove other AWS credential sources, and prevent fallback to workload metadata credentials.

## P0: credential creation and disclosure

| ID       | Proposed rule                                                                                                          | Surface         | Notes                                                                                                                                                                                                                        |
| -------- | ---------------------------------------------------------------------------------------------------------------------- | --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CRED-006 | Deny input forms on allowed resource types that create or expose agent-usable credentials, private keys, or passwords. | Resource Policy | Implemented in `policy/policies/cred/denyCredentialProducingResources.ts` for secret generation, EC2 password retrieval, and generated AWS Native EC2 key material. Unconditionally unsafe resource types are denied by `EXEC-003`. |

IAM rules own IAM users, identity providers, signing certificates, and protected execution identities. Data and network rules own public or cross-account delivery paths. Pulumi secret marking does not make a credential safe from the untrusted program because the program can consume a secret output.

## P0: IAM and authority escalation

The policy permits only the IAM resource types supported by the bounded IAM implementation. `EXEC-003` denies all other IAM, Organizations, and account-administration resource types. A trusted AWS permissions boundary limits the effective authority of allowed roles and policies.

| ID      | Proposed rule                                                                          | Surface                       | Notes                                                                                                                                                                                                                                               |
| ------- | -------------------------------------------------------------------------------------- | ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| IAM-002 | Validate sandbox IAM identities and attach the trusted permissions boundary.           | Resource Policy / remediation | Implemented in `policy/policies/iam/requireBoundedIamResources.ts`; requires exact `permissionsBoundaryArn`, blocks policy collisions with the boundary, and supports optional `iamNamePrefix` validation and `iamPathPrefix` auto-remediation/validation. |
| IAM-012 | Restrict role trust to exact approved AWS service principals and `sts:AssumeRole`.     | Resource Policy               | Implemented in `policy/policies/iam/restrictIamRoleTrust.ts`; AWS and federated principals are not supported.                                                                                                                                              |
| IAM-017 | Deny resource-policy grants that are not owned by a narrow supported integration rule. | Resource Policy               | Implemented in `policy/policies/iam/denyUnsupportedResourcePolicies.ts`; also denies unsupported Lambda permission principals.                                                                                                                             |

The trusted runner must prevent the agent and generated program from making direct AWS API calls. `IAM-002` still requires the exact permissions boundary because agent-authored workloads can receive role credentials and make AWS calls after deployment. Treat the complete boundary as authority available to arbitrary workload code. It must remain safe if a workload extracts and discloses its temporary credentials.

Every workload role reference must depend on a bounded role declared in the same stack. This relationship requires stack validation through the role property's Pulumi dependencies; an unknown ARN alone is not sufficient. Role trust uses one exact configured allowlist of AWS service principals for all roles. It does not need to match each workload type to a different trust principal.

Pulumi policies must also prevent the agent from managing the trusted boundary or protected control-plane identities through declared resources. Restrictions on the runner's AWS identity are useful defense in depth when the user can configure them, but this project does not assume that the user can change those permissions.

## P0: supported service integrations

| ID              | Proposed rule                                                                        | Surface         | Notes                                                                                      |
| --------------- | ------------------------------------------------------------------------------------ | --------------- | ------------------------------------------------------------------------------------------ |
| INTEGRATION-001 | Allow S3 to invoke Lambda only from an identified same-account source bucket.        | Resource Policy | Requires the exact action and service principal, source account, and source bucket ARN.    |
| INTEGRATION-002 | Allow EventBridge to invoke Lambda only from an identified same-account source rule. | Resource Policy | Requires the exact action and service principal, source account, and source rule ARN.      |
| INTEGRATION-003 | Allow SNS to send to SQS only from an identified same-account source topic.          | Resource Policy | Requires the exact queue, action, service principal, source account, and source topic ARN. |

These are provider-specific adapters for one general rule: a resource-policy grant to an AWS service must identify the source account and source resource when the service supports those conditions. This prevents an uncontrolled source from invoking or writing to a billed sandbox resource. `IAM-017` denies principal grants that no supported integration adapter validates.

## P0: indirect provisioning and executable workloads

Indirect provisioning resources can create child resources or perform AWS actions that Policy cannot inspect. `EXEC-003` is the only policy that denies these resource types. Its source-controlled decision inventory denies CloudFormation, Service Catalog, SSM automation, build and deployment systems, Step Functions, Bedrock agents, and unknown generic provisioning resources.

Compute workloads are allowed to run arbitrary agent-authored code. Public workload ingress and unrestricted Internet egress are accepted by the security model. Escape policies enforce same-stack bounded role relationships. Cost policies own service-specific capacity limits. Escape policies do not repeat the resource-type admission decision, approve workload code, or add hardening that does not reduce authority under this model.

| ID         | Proposed rule                                                                                                                                  | Surface                   | Notes                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ESCAPE-011 | Require workload roles, instance profiles, and IAM role policy attachments to resolve to an exact bounded IAM role declared in the same stack. | Stack Validation, limited | Implemented in `policy/policies/escape/requireSameStackWorkloadRoles.ts` for Lambda, ECS, EKS, Batch, App Runner, EC2 workloads, EventBridge rules/targets, S3 replication/metadata roles, SNS feedback/subscription roles, and IAM role policy attachments. Because `StackValidationPolicy` executes after resource mutations during `pulumi up`, AWS IAM permissions boundaries (with path-scoped `iam:PassRole` or SCPs where available) remain the hard pre-create wall. |

Lambda capacity belongs to `COST-006`; EC2 size and autoscaling belong to `COST-003`, and EC2 storage belongs to `COST-005`. Container privilege and IMDS hardening do not constrain deliberately malicious workload code when all available workload roles are bounded and the account satisfies the sandbox suitability requirements. Private artifact restrictions do not add an authority boundary because arbitrary workload code and Internet data sources are already allowed; the trusted permissions boundary must prevent durable AWS access.

---

# P1: protected network connectivity

The sandbox accepts ordinary VPC construction, public ingress, and unrestricted Internet egress. Network policy does not constrain protocols, ports, public IP addresses, load balancers, TLS, security-group design, routes within the isolated account, or client VPC endpoints. Data exposure, domain control, log delivery, and network cost belong to their applicable `DATA`, service capability, and `COST` rules.

| ID      | Rule                                                                                                                                                        | Surface         | Notes                                                                                                                                                                                                                                                                                                                                                                                                                          |
| ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| NET-001 | Deny resources that can connect or share the sandbox network with another VPC, AWS account, client network, on-premises network, or hybrid AWS environment. | Resource Policy | Implemented by the `EXEC-003` resource-type decisions. Denied families include Direct Connect, Network Manager and Cloud WAN, Transit Gateway, VPC peering, Site-to-Site VPN, Client VPN, local gateways, route servers, Route 53 Resolver and Profiles, AWS RAM, VPC Lattice, PrivateLink endpoint-service publication and acceptance, and Global Accelerator cross-account attachments. Client VPC endpoints remain allowed. |

# P1: commercial commitment and high-cost containment

Cost controls use two strategies. `EXEC-003` denies commercial commitments and niche high-cost services that the sandbox does not need. Property and stack policies bound the cost of useful services that remain allowed.

| ID       | Proposed rule                                                                                  | Surface                   | Notes                                                                                                                                              |
| -------- | ---------------------------------------------------------------------------------------------- | ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| COST-001 | Deny commercial commitments that ordinary resource cleanup cannot stop.                        | Resource Policy           | `EXEC-003` owns type denials for Savings Plans, reserved capacity, dedicated hosts, domain registration, Shield subscriptions, and similar forms.  |
| COST-002 | Deny niche high-fixed-cost services that are outside the application-development baseline.     | Resource Policy           | Prefer a clear type denial to complex capacity controls for services the sandbox does not need.                                                    |
| COST-003 | Bound compute size and quantity.                                                               | Resource Policy           | Cover instance class, tenancy, GPU and accelerator classes, fleets, node groups, and autoscaling limits.                                           |
| COST-004 | Bound managed service capacity.                                                                | Resource Policy           | Cover database and cache classes, node counts, provisioned capacity, serverless maximums, streams, clusters, and managed environments.             |
| COST-005 | Bound storage, IOPS, and throughput.                                                           | Resource Policy           | Cover block, file, object, backup, database, and snapshot allocations.                                                                             |
| COST-006 | Bound function execution capacity.                                                             | Resource Policy           | Cover Lambda memory, timeout, ephemeral storage, reserved concurrency, and provisioned concurrency.                                                |
| COST-007 | Bound replication, recurring exports, log volume, and retention.                               | Resource Policy           | Cover multi-Region replication, backup copies, recurring exports, tracing, metrics, and retention periods.                                         |
| COST-008 | Bound fixed-cost network resources.                                                            | Resource Policy           | Cover NAT gateways, load balancers, public IPv4 addresses, and other useful resources with hourly charges.                                         |
| COST-009 | Bound total resource counts within the stack, including counts for high-cost resource classes. | Stack Validation, limited | Stack validation cannot count resources in other stacks or resources created outside Pulumi; account cleanup and quotas cover that remaining risk. |

No cost limit is currently enforced. Each cost rule needs a reviewed inventory of applicable resource types and provider-specific properties before implementation.

---

# P2: resource-property review

`EXEC-003` records the coarse allow or deny decision for every resource type. An allowed type can still contain an individual property that creates durable credentials, unbounded workload authority, protected network connectivity, a commercial commitment, or unacceptable cost.

The remaining work is to review allowed resource schemas for those properties. Each concrete finding belongs to its owning `CRED`, `IAM`, `ESCAPE`, `NET`, or `COST` rule. This section does not guess controls before that analysis is complete.

Review each allowed resource type for:

- credential-producing modes and outputs;
- IAM roles, instance profiles, trust, and service-role relationships;
- indirect or hidden provisioning behavior;
- private or cross-account network connectivity;
- commercial commitments;
- size, capacity, quantity, replication, retention, and other cost properties; and
- provider-specific property forms and unknown preview values.

Record reviewed allowlist entries and required policies in `policy/policies/resource/approvedResourceTypes.ts`. Add positive, negative, bypass, and unknown-value tests when a review finds a property-level control.

---

---

# Implementation principles

1. Use deterministic code for mandatory rules. Do not use an LLM to make an authorization decision.
2. Prefer allowlists over denylists for packages, resource types, principals, actions, Regions, accounts, and expensive sizes.
3. Normalize IAM and resource policy documents before evaluation. Support object, JSON string, and provider-specific document forms.
4. Keep provider-specific adapters versioned and tested. Do not assume `pulumi-aws` and `aws-native` use the same type tokens or property shapes.
5. Report one stable rule ID in every violation.
6. Give a precise remediation message, but do not automatically remediate authority or identity controls unless the result is unambiguous.
7. Fail closed for unsupported resource types and relevant authority, network, and cost property forms.
8. Do not add runtime modes or configuration that can selectively enable a source-denied resource type for agent runs. The only supported runtime bypass is the optional, fail-closed `callerExemption` block injected via a trusted Pulumi ESC `policyConfig` environment for explicitly allowlisted personal human tokens (`tokenType === "personal"` and `userLogin` in `exemptPersonalUsers`).
9. For a security-critical property that can be unknown during preview, let the Policy SDK unknown-value error propagate. Do not report a mandatory violation solely because the preview value is unknown. Unit tests must verify that policy code does not catch the error or treat the value as absent or invalid.
10. Use resource validation for checks on one resource. Use stack validation when a rule must prove a same-stack dependency, and keep independent per-resource checks where possible.
11. Keep mandatory runner-supplied settings in `configSchema.required` without defaults so missing configuration fails closed. Never list an optional setting that has a `default` in `required`, because `pulumi policy validate-config` and `enable --config` reject config files that omit required keys before applying defaults. Treat published policy names and config keys as breaking contracts because the engine silently ignores unknown keys.
12. Evaluate property-limit rules (such as `COST-*`) using AWS's effective provider default rather than bare property omission (for example, Lambda `timeout` defaults to 3s while omitted CloudWatch `retentionInDays` means never expire), and normalize stringified booleans or single-element lists that non-TypeScript Pulumi SDKs or bridged schemas can deliver.
13. If configuration introduces wildcard exemptions or allowlists, escape regex metacharacters, anchor the full value, collapse repeated wildcards, and fail closed on invalid patterns or non-array config values.

# Proposed implementation order

## Phase 1: minimum safe managed-resource gate

- EXEC-002 and EXEC-003: fixed package admission and one reviewed resource-type decision inventory.
- TARGET-002 through TARGET-004: AWS provider and target checks visible to resource callbacks.
- CRED-006: unsafe credential-producing input forms on allowed types.
- IAM-002, IAM-012, and IAM-017: bounded IAM properties, trust, and resource policies.
- INTEGRATION-001 through INTEGRATION-003: narrow service-to-service grants with identified sources.
- ESCAPE-011: same-stack bounded workload roles and instance-profile chains.
- Initial resource-property reviews for credential, IAM, protected-network, and cost controls.

## Phase 2: bounded workload authority

- A normalized IAM policy and trust-policy evaluator.
- Same-stack bounded workload roles.
- Lambda, EC2, and container capacity controls.
- Protected network connectivity denials and service integration source validation.
