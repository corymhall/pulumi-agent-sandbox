# Pulumi agent sandbox policy

This repository is a TypeScript Pulumi policy pack for an AWS agent sandbox.

Read `SECURITY_MODEL.md` before using or changing the policy pack. It defines the required runner isolation, account suitability requirements, accepted public networking model, and known limits. `RULES.md` contains the rule inventory. Implemented policies are exported from `policies/index.ts`.

> [!WARNING]
> Use this policy pack only with a dedicated sandbox account that contains no sensitive data and has no connectivity to production or other protected networks. Agent-authored workloads can have public ingress and unrestricted Internet egress. Assume that workload data and bounded workload credentials can leave the account. Do not use this policy pack with a production or sensitive account.

## Development

Install dependencies and run all checks:

```sh
npm install
npm test
```

The checks use Oxc:

```sh
npm run format:check # Check formatting with Oxfmt.
npm run lint         # Lint with Oxlint.
npm run typecheck    # Run Oxlint's type-aware linting and type checking.
```

Apply automatic formatting and safe lint fixes:

```sh
npm run format
npm run lint:fix
```

Oxlint type checking is experimental. The build continues to use TypeScript because it must emit JavaScript and declarations in `bin/`:

```sh
npm run build
```

### Resource-type inventory

`EXEC-003` uses the checked-in exact provider inventory in `policies/resource/reviewedResourceTypes.ts`. Regenerate it after a provider schema upgrade, then review the allow and deny classifiers in `policies/resource/resourceTypeDecisions.ts`:

```sh
node scripts/generateResourceTypeInventory.mjs \
  /path/to/pulumi-aws/schema.json \
  /path/to/pulumi-aws-native/schema.json \
  /path/to/pulumi-awsx/schema.json
npm run format
npm test
```

A new resource type remains denied until the inventory and decision logic are checked in. Services listed in `policies/resource/deferredServiceNames.ts` also remain denied until their service-specific controls are implemented and tested.

## Implemented policies

| Rule              | Behavior                                                                                                                                                       |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EXEC-002`        | Allows only the `aws`, `awsx`, and `aws-native` resource packages.                                                                                             |
| `EXEC-003`        | Applies one source-controlled allow or deny decision to every reviewed resource type and denies unknown types.                                                 |
| `TARGET-002`      | Requires `aws` and `aws-native` providers to use `us-east-2`, with narrow `us-east-1` resource exceptions. `awsx` is checked through its managed AWS children. |
| `TARGET-003`      | Rejects provider authentication inputs so credentials come from the trusted runner environment.                                                                |
| `TARGET-004`      | Rejects custom service endpoints configured on `aws` and `aws-native` providers.                                                                               |
| `CRED-006`        | Rejects credential-producing input forms on otherwise allowed resource types.                                                                                  |
| `ESCAPE-006`      | Rejects direct EC2 instance-profile inputs; bounded profiles remain available for Batch.                                                                       |
| `ESCAPE-011`      | Requires Lambda, ECS, EKS, Batch, and App Runner roles to reference exact bounded IAM resources declared in the same stack.                                    |
| `IAM-002`         | Remediates bounded roles with the trusted permissions boundary and restricts IAM identities to configured prefixes.                                            |
| `IAM-012`         | Restricts role trust policies to configured AWS service principals and `sts:AssumeRole`.                                                                       |
| `IAM-017`         | Rejects resource-policy grants that are not owned by a supported integration rule.                                                                             |
| `DATA-007`        | Rejects explicit KMS key policies so keys use AWS default IAM delegation.                                                                                      |
| `INTEGRATION-001` | Allows bounded same-account S3-to-Lambda invocation permissions.                                                                                               |
| `INTEGRATION-002` | Allows bounded same-account EventBridge-to-Lambda invocation permissions.                                                                                      |
| `INTEGRATION-003` | Allows bounded same-account SNS-to-SQS resource policies.                                                                                                      |

`TARGET-003` cannot inspect the provider process environment or prove that the trusted runner isolated credentials correctly. Pulumi ESC is one possible credential source; it is not required. The runner must keep credentials out of the agent and generated program processes, remove other AWS credential sources, and prevent fallback to workload metadata credentials.

`IAM-002` requires trusted policy configuration for `permissionsBoundaryArn`, `iamNamePrefix`, and `iamPathPrefix`. `IAM-012` applies one exact allowlist of AWS service principals to every role; workload types do not need separate trust-principal lists. Each integration policy requires `sandboxAccountId` and `sandboxNamePrefix`.

`ESCAPE-011` requires each supported workload role property to match a bounded IAM role declared in the same stack. Batch EC2 compute can use a bounded same-stack instance profile; `ESCAPE-006` denies instance profiles on direct EC2 workload forms. The trusted permissions boundary must remain safe if arbitrary workload code extracts and discloses its temporary role credentials.

## Local use

From a Pulumi project, run a preview with this policy pack:

```sh
pulumi preview \
  --policy-pack /path/to/pulumi-agent-sandbox-policy \
  --policy-pack-config /path/to/policy-config.json
```

The default enforcement level is `mandatory` so that new policies block violations unless they explicitly select a different level.

Policy configuration is keyed by policy name. Integration configuration must be repeated because each policy receives only its own configuration:

```json
{
    "iam-002-require-bounded-iam-resources": {
        "permissionsBoundaryArn": "arn:aws:iam::123456789012:policy/sandbox-boundary",
        "iamNamePrefix": "sandbox-",
        "iamPathPrefix": "/sandbox/"
    },
    "iam-012-restrict-role-trust": {
        "allowedServicePrincipals": ["events.amazonaws.com", "lambda.amazonaws.com"]
    },
    "integration-001-allow-s3-lambda-invocation": {
        "sandboxAccountId": "123456789012",
        "sandboxNamePrefix": "sandbox-"
    },
    "integration-002-allow-eventbridge-lambda-invocation": {
        "sandboxAccountId": "123456789012",
        "sandboxNamePrefix": "sandbox-"
    },
    "integration-003-allow-sns-sqs-delivery": {
        "sandboxAccountId": "123456789012",
        "sandboxNamePrefix": "sandbox-"
    }
}
```

To publish a version to Pulumi Cloud, update `version` in `package.json`, then run:

```sh
pulumi policy publish <organization>
```
