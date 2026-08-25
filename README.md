# Pulumi agent sandbox policy

This repository is a TypeScript Pulumi policy pack for an AWS agent sandbox.

`RULES.md` contains the rule inventory. Implemented policies are exported from `policies/index.ts`.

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

## Implemented policies

| Rule              | Behavior                                                                                                                                                       |
| ----------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EXEC-001`        | Blocks Node.js and Python dynamic resources.                                                                                                                   |
| `EXEC-002`        | Allows only the `aws`, `awsx`, and `aws-native` resource packages.                                                                                             |
| `TARGET-002`      | Requires `aws` and `aws-native` providers to use `us-east-2`, with narrow `us-east-1` resource exceptions. `awsx` is checked through its managed AWS children. |
| `TARGET-003`      | Rejects provider authentication inputs so credentials can come from ESC-projected environment variables.                                                       |
| `TARGET-004`      | Rejects custom service endpoints configured on `aws` and `aws-native` providers.                                                                               |
| `CRED-006`        | Rejects resources and input forms that create or expose agent-usable credentials.                                                                              |
| `IAM-001`         | Optionally rejects all IAM resources; disabled by default.                                                                                                     |
| `IAM-002`         | Remediates bounded roles with the trusted permissions boundary and restricts IAM identities to configured prefixes.                                            |
| `IAM-012`         | Restricts role trust policies to configured AWS service principals and `sts:AssumeRole`.                                                                       |
| `IAM-017`         | Rejects resource-policy grants that are not owned by a supported integration rule.                                                                             |
| `IAM-019`         | Rejects AWS Organizations and account-management resources.                                                                                                    |
| `DATA-007`        | Rejects explicit KMS key policies so keys use AWS default IAM delegation.                                                                                      |
| `INTEGRATION-001` | Allows bounded same-account S3-to-Lambda invocation permissions.                                                                                               |
| `INTEGRATION-002` | Allows bounded same-account EventBridge-to-Lambda invocation permissions.                                                                                      |
| `INTEGRATION-003` | Allows bounded same-account SNS-to-SQS resource policies.                                                                                                      |

`TARGET-003` cannot inspect the process environment or prove that ESC supplied the credentials. The runtime environment must remove other AWS credential sources and prevent fallback to workload metadata credentials.

`IAM-002` requires trusted policy configuration for `permissionsBoundaryArn`, `iamNamePrefix`, and `iamPathPrefix`. `IAM-012` accepts an exact allowlist of AWS service principals. Each integration policy requires `sandboxAccountId` and `sandboxNamePrefix`. The sandbox AWS identity must enforce the same boundary and naming controls for direct AWS API calls.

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
