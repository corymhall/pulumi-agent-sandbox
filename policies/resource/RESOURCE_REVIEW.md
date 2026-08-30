# Resource review guide

## Purpose

This guide defines the dimensions used to review AWS resource types for the sandbox. It explains why each dimension matters and separates accepted capabilities from paths that can escape the sandbox authority boundary.

A resource type is not unsafe only because it can run arbitrary code, accept public traffic, or send data to the Internet. These capabilities are accepted by the security model. The review must identify a concrete path to a security objective before it denies or defers a resource type.

Property-level risks do not always require a type denial. When a policy can validate the security-critical properties and relationships, record the type as `allow-with-controls` and name the required policies.

## Review dimensions

| Dimension | Review question                                                                                                               | Why it matters                                                                                                                                                                              |
| --------- | ----------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Compute   | Can the resource or its workload obtain, create, delegate, or persist AWS authority outside the trusted permissions boundary? | Arbitrary workload code can intentionally disclose credentials or create an external access path. Compute is acceptable when all available AWS authority stays within the trusted boundary. |

Additional dimensions will be added as their review standards are agreed.

## Compute

### Accepted capability

Compute workloads can run arbitrary agent-authored code. The code, its dependencies, its configuration, and its inputs are untrusted. A workload can intentionally obtain and disclose its own temporary workload credentials.

The sandbox also accepts public workload ingress and unrestricted Internet egress. The ability to execute code or communicate with an external system is therefore not, by itself, a reason to deny a resource type.

### Why compute matters

Arbitrary code can attempt to turn its available AWS authority into persistent or broader authority. For example, a malicious Lambda function can try to:

1. call `iam:CreateAccessKey`;
2. create or modify an IAM identity;
3. pass or assume a more powerful role;
4. grant an external principal access through a resource policy; or
5. send credentials or another access mechanism to an external system.

This becomes an authority escape only when the workload's effective permissions allow the operation. The trusted permissions boundary must remain safe if arbitrary workload code extracts and discloses all credentials available to it.

### Required boundary

An accepted compute resource must not receive runner credentials or another protected credential. When it uses an AWS role, the applicable policies must require a bounded role created in the same stack and must validate the complete role-reference chain exposed to Pulumi Policy.

The trusted permissions boundary must prevent the workload from:

- creating or recovering reusable AWS credentials;
- creating or modifying unbounded IAM identities;
- modifying or bypassing the trusted permissions boundary;
- passing or assuming protected roles;
- creating unsupported public or external AWS authority grants; and
- establishing another persistent authority path outside the sandbox boundary.

### Resource-type review standard

Allow a compute resource type when its ability to execute arbitrary code is the only compute concern and policies can constrain its AWS role to the accepted boundary.

Use `allow-with-controls` when role properties or same-stack relationships require validation. Name the policies that enforce those controls.

Deny or defer the type only when there is a concrete authority path that the available policy surfaces cannot validate. Record that path in the review reason. Do not use general statements such as "the resource runs code" or "the service can perform actions" as the reason.

### Review questions

For each compute resource type, ask:

1. What AWS identity does the workload use?
2. Can it receive runner credentials or another protected credential?
3. Can each role reference be restricted to a bounded role created in the same stack?
4. Can it pass or assume a different role?
5. Can it cause a service to perform AWS control-plane operations with authority that is not represented by the validated workload role?
6. Does it create or return a reusable credential directly to the Pulumi program?
7. If the workload discloses all credentials available to it, does the trusted permissions boundary still contain its effective AWS authority?

If a concern cannot identify the identity, permission, grant, or credential that crosses the boundary, it is not a sufficient compute-based reason to deny the type.

### Examples

#### Lambda with a bounded role

A Lambda function can run malicious code and exfiltrate its temporary role credentials. This is accepted when the role is created in the same stack and has the exact trusted permissions boundary. The function resource should be allowed with the policies that validate this relationship.

#### Lambda that can create access keys

A Lambda function whose effective permissions include `iam:CreateAccessKey` can create and disclose a persistent credential. This is not acceptable. The primary failure is the workload authority boundary, not the existence of Lambda compute.

#### Compute without an AWS role

A workload that receives no AWS identity cannot create an AWS authority escape only because it can run code and use the Internet. Other review dimensions, such as cost or protected-network connectivity, can still apply.
