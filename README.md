# Pulumi agent sandbox policy

This repository is a TypeScript Pulumi policy pack for an AWS agent sandbox.

Read `SECURITY_MODEL.md` before using or changing the policy pack. It defines the required system controls, accepted risks, policy goals, and known limits. `RULES.md` contains the rule inventory. Implemented policies are exported from `policies/index.ts`.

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

Oxlint type checking is experimental. The build continues to use TypeScript because it must emit JavaScript and declarations in `bin/`, and `build:pack` bundles a zero-runtime-dependency self-contained policy pack in `dist/`:

```sh
npm run build        # Compile TypeScript to bin/.
npm run build:pack   # Bundle dist/index.js, THIRD_PARTY_NOTICES.md, and launcher.
npm run test:smoke   # Offline-install dist/ and exercise Analyzer RPCs over gRPC.
```

`npm test` runs `check`, `test:unit`, `build:pack`, and `test:smoke`.

### TypeScript standards

[AGENTS.md](AGENTS.md) defines the type and review guidance for both production code and tests. Oxlint runs built-in and type-aware TypeScript checks from `.oxlintrc.json`, rejecting explicit `any`, unsafe assignments, arguments, calls, member access, returns, and narrowing assertions (`no-explicit-any`, `no-unsafe-*`), as well as non-null assertions (`no-non-null-assertion`) and TypeScript error-suppression directives (`ban-ts-comment`). The type-aware checks run with `npm run typecheck`. TypeScript enables `noUncheckedIndexedAccess` so that array and dictionary reads include the possibility of a missing entry.

Use provider-derived resource types, named domain types, and documented test fixtures. Raw input readers, parsers, validators, and test helpers may use `unknown` and `Record<string, unknown>`. A validation boundary can span several functions. Preserve established domain types downstream and let Pulumi unknown-value errors propagate. Explain non-obvious assertion invariants during review; lint rules do not replace runtime validation or review.

### Resource-type allowlist

`EXEC-003` enforces default-deny admission backed by the reviewed allowlist in `policies/resource/approvedResourceTypes.ts` and permanent-deny rules in `policies/resource/resourceTypeDecisions.ts`:

- **Approved (`allow` / `allow-with-controls`):** Explicitly reviewed `aws`, `aws-native`, and `awsx` resource types permitted in the sandbox.
- **Permanently denied:** Dynamic providers, unconditional credential producers, unsupported IAM types, indirect provisioning (such as CloudFormation, Elastic Beanstalk, CodePipeline, Step Functions), commercial commitments, and protected network connectivity.
- **Unreviewed (default-deny):** Any other existing or newly added resource type fails closed with a message instructing the agent to stop and ask the user to review and allowlist it before deploying.

To approve a new resource type after reviewing its IAM roles, resource policies, credential outputs, and cost properties, add it to `policies/resource/approvedResourceTypes.ts`, add any required policy adapters or tests, and run `npm test`.

## Implemented policies

| Rule              | Behavior                                                                                                                                                                          |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `EXEC-002`        | Allows only the `aws`, `awsx`, and `aws-native` resource packages.                                                                                                                |
| `EXEC-003`        | Enforces default-deny resource admission using the reviewed allowlist in `policies/resource/approvedResourceTypes.ts` and permanent-deny rules.                                   |
| `TARGET-002`      | Requires `aws` and `aws-native` providers and resource overrides to use `us-east-2`, `us-west-2`, or `us-east-1`. `awsx` is checked through its managed AWS children.             |
| `TARGET-003`      | Rejects provider authentication inputs so credentials come from the trusted runner environment.                                                                                   |
| `TARGET-004`      | Rejects custom service endpoints, proxy overrides, and custom TLS/insecure transport settings on `aws` and `aws-native` providers.                                                |
| `CRED-006`        | Rejects credential-producing input forms on otherwise allowed resource types.                                                                                                     |
| `ESCAPE-011`      | Requires workload roles, instance profiles, and IAM role policy attachments to reference exact bounded IAM resources declared in the same stack.                                  |
| `IAM-002`         | Remediates bounded roles with the trusted workload permissions boundary and optional IAM path prefix, blocks boundary-name collisions, and optionally enforces IAM name prefixes. |
| `IAM-012`         | Restricts role trust policies to configured AWS service principals and `sts:AssumeRole`.                                                                                          |
| `IAM-017`         | Rejects resource-policy grants that are not owned by a supported integration rule.                                                                                                |
| `INTEGRATION-001` | Allows bounded same-account S3-to-Lambda invocation permissions.                                                                                                                  |
| `INTEGRATION-002` | Allows bounded same-account EventBridge-to-Lambda invocation permissions.                                                                                                         |
| `INTEGRATION-003` | Allows bounded same-account SNS-to-SQS resource policies.                                                                                                                         |

`TARGET-003` cannot inspect the provider process environment or prove that the trusted runner isolated credentials correctly. Pulumi ESC is one possible credential source; it is not required. The runner must keep credentials out of the agent and generated program processes, remove other AWS credential sources, and prevent fallback to workload metadata credentials.

`IAM-002` requires trusted policy configuration for `permissionsBoundaryArn`; `iamNamePrefix` and `iamPathPrefix` are optional so bug reproductions can use auto-named roles while optionally auto-remediating a path like `/sandbox-agent/` for path-scoped `iam:PassRole` isolation under a two-boundary AWS setup. `IAM-012` applies one exact allowlist of AWS service principals to every role; workload types do not need separate trust-principal lists. Each integration policy requires `sandboxAccountId` and `sandboxNamePrefix`.

`ESCAPE-011` is a `StackValidationPolicy` that verifies workload role, instance-profile, and IAM attachment properties resolve to exact same-stack bounded IAM resources. Because Pulumi evaluates stack policies after resource mutations during `pulumi up`, AWS IAM permissions boundaries (with path-scoped `iam:PassRole` or SCPs where available) remain the hard pre-create boundary. The trusted workload permissions boundary must remain safe if arbitrary workload code extracts and discloses its temporary role credentials.

## Local use

Build the self-contained pack and run a preview from a Pulumi project (pointing `--policy-pack` at `dist/` avoids runtime `npm install` fetches and ships zero external dependencies):

```sh
npm run build:pack
pulumi preview \
  --policy-pack /path/to/pulumi-agent-sandbox-policy/dist \
  --policy-pack-config /path/to/policy-config.json
```

The default enforcement level is `mandatory` so that new policies block violations unless they explicitly select a different level.

Policy configuration is keyed by policy name. Integration configuration must be repeated because each policy receives only its own configuration:

```json
{
    "iam-002-require-bounded-iam-resources": {
        "permissionsBoundaryArn": "arn:aws:iam::123456789012:policy/pulumi-agent-sandbox-workload-boundary-dev",
        "iamPathPrefix": "/sandbox-agent/"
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

To publish a self-contained version to Pulumi Cloud, update `version` in `package.json`, build `dist/`, and publish from `dist/`:

```sh
npm run build:pack
(cd dist && pulumi policy publish <organization>)
```
