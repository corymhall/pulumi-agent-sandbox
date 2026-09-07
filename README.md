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

Oxlint type checking is experimental. The build continues to use TypeScript because it must emit JavaScript and declarations in `bin/`:

```sh
npm run build
```

### TypeScript standards

Oxlint loads the vendored [anti-slop rules](tools/oxlint/anti-slop/UPSTREAM.md)
from `.oxlintrc.json`. [AGENTS.md](AGENTS.md) defines the type and review guidance;
the vendored plugin notes record local rule changes. The selected rules are errors.
Runtime `typeof` checks are permitted in parsers, validators, callback checks,
and branches over validated union types. Review whether each check establishes
what the following operation needs; a type-predicate return annotation is not
required. Disabled rules and the unused Effect plugin are not included in the
local copy.

The configuration also rejects explicit `any`, unsafe assignments, arguments,
calls, member access, returns, and narrowing assertions. Non-null assertions and
TypeScript error-suppression directives are rejected. The unsafe-value checks run with
`npm run typecheck`. TypeScript enables `noUncheckedIndexedAccess` so that array
and dictionary reads include the possibility of a missing entry.

Use provider-derived resource types, named domain types, and documented test
fixtures. Raw input readers, parsers, validators, and test helpers may use
`unknown` and `Record<string, unknown>`. A validation boundary can span several
functions. Preserve established domain types downstream and let Pulumi unknown-value
errors propagate. `AGENTS.md` defines the type and JSDoc requirements
for both code and tests. Explain non-obvious assertion invariants during review;
no fixed `SAFETY:` marker is required. The type-aware unsafe-assertion rule remains
enabled. Lint rules do not replace runtime validation or review.

Keep `oxlint` and `@oxlint/plugins` at the same exact version. To update the
vendored plugin, review the upstream changes and its recorded revision before
replacing files. The vendored plugin is excluded from formatting and linting.
By explicit project decision, `scripts/` is excluded from Oxlint, including
`npm run typecheck`; formatting and suppression-comment checks still cover scripts.
Policy code and tests remain included. Do not move them into excluded paths.

`npm run test:lint` checks selected rule behavior with both rejected and valid
examples and rejects suppression comments in owned code and tests. It runs first
in `npm run check`. The full policy migration remains
separate from installation of the rules.

### Resource-type inventory

`EXEC-003` uses the checked-in exact provider inventory in `policies/resource/reviewedResourceTypes.ts`. Regenerate it after a provider schema upgrade, then review the allow and deny classifiers in `policies/resource/resourceTypeDecisions.ts`:

```sh
node scripts/generateResourceTypeInventory.mjs \
  /path/to/pulumi-aws/schema.json \
  /path/to/pulumi-aws-native/schema.json \
  /path/to/pulumi-awsx/schema.json
npm run generate:resource-modules
npm run format
npm test
```

`policies/resource/resourceTypeReviews.json` records the resource-level review status, reason, and required policies for every allowed type. `policies/resource/reviewedResourceModules.md` renders those records under foldable service-module headings. Review metadata documents the decision but does not change authorization. `policies/resource/RESOURCE_REVIEW.md` defines the review dimensions and explains why each dimension matters.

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
| `ESCAPE-011`      | Requires Lambda, ECS, EKS, Batch, and App Runner roles to reference exact bounded IAM resources declared in the same stack.                                    |
| `IAM-002`         | Remediates bounded roles with the trusted permissions boundary and restricts IAM identities to configured prefixes.                                            |
| `IAM-012`         | Restricts role trust policies to configured AWS service principals and `sts:AssumeRole`.                                                                       |
| `IAM-017`         | Rejects resource-policy grants that are not owned by a supported integration rule.                                                                             |
| `INTEGRATION-001` | Allows bounded same-account S3-to-Lambda invocation permissions.                                                                                               |
| `INTEGRATION-002` | Allows bounded same-account EventBridge-to-Lambda invocation permissions.                                                                                      |
| `INTEGRATION-003` | Allows bounded same-account SNS-to-SQS resource policies.                                                                                                      |

`TARGET-003` cannot inspect the provider process environment or prove that the trusted runner isolated credentials correctly. Pulumi ESC is one possible credential source; it is not required. The runner must keep credentials out of the agent and generated program processes, remove other AWS credential sources, and prevent fallback to workload metadata credentials.

`IAM-002` requires trusted policy configuration for `permissionsBoundaryArn`, `iamNamePrefix`, and `iamPathPrefix`. `IAM-012` applies one exact allowlist of AWS service principals to every role; workload types do not need separate trust-principal lists. Each integration policy requires `sandboxAccountId` and `sandboxNamePrefix`.

`ESCAPE-011` requires each supported workload role or instance-profile property to resolve through exact same-stack IAM resources to a bounded role. The trusted permissions boundary must remain safe if arbitrary workload code extracts and discloses its temporary role credentials.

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
