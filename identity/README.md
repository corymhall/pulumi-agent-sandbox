# Agent sandbox identity

Pulumi stack for human and AI agent identity federation between AWS and Pulumi Cloud / ESC, eliminating long-lived AWS keys and Pulumi access tokens from developer workstations.

## Architecture

Humans authenticate to Pulumi Cloud as themselves. Local AI agents authenticate through a sealed, minimal AWS role in [AWS Credential Daemon (`credsd`)](https://github.com/aws/credential-daemon) to mint a short-lived Pulumi **agent team** token, which can only open specific ESC environments and stacks.

```text
Human path:
  pulumi login (personal user)
    -> pulumi env open / pulumi env run (fn::open::aws-login)
    -> AWS STS AssumeRoleWithWebIdentity + IAM OIDC TIP
    -> AWS session (aws:OriginIdentity/Subject includes pulumi.user.login:<handle>)

Agent path:
  credsd (seals minimal AWS bootstrap role via IAM Roles Anywhere)
    -> AWS CLI credential_process (short-lived AWS session)
    -> sts:GetWebIdentityToken (5-min OIDC JWT from regional STS)
    -> POST https://api.pulumi.com/api/oauth/token (15-min Pulumi agent team token)
    -> PULUMI_CREDENTIAL_HELPER (in-memory token) -> pulumi env open / pulumi env run
    -> AWS STS AssumeRoleWithWebIdentity + IAM OIDC TIP
    -> AWS session (aws:OriginIdentity/Subject includes pulumi.token.type & pulumi.token.team)
```

The `AWS -> Pulumi -> AWS` indirection for the agent exists because `credsd` does not yet implement RFC 8693 OAuth 2.0 Token Exchange natively. Using AWS Outbound Web Identity Federation as the anchor avoids running a custom token broker while keeping long-lived credentials for both AWS and Pulumi off disk.

## What this stack manages

- **Local PKI (`@pulumi/tls`)**
  - Self-signed CA and signed client X.509 certificate (`ECDSA P-256`, required by `credsd`'s Roles Anywhere signer) for AWS IAM Roles Anywhere. Private keys are stored encrypted as Pulumi secrets in stack state.
- **AWS (`@pulumi/aws-native` + `@pulumi/aws`)**
  - IAM Roles Anywhere `TrustAnchor` (`CERTIFICATE_BUNDLE`) and `Profile` (`durationSeconds: 900`) scoped to the minimal agent bootstrap role.
  - A minimal agent bootstrap IAM role (`aws-native.iam.Role`) trusted only by `rolesanywhere.amazonaws.com` (conditioned on `aws:SourceArn` and `aws:PrincipalTag/x509Subject/CN = local-agent`), whose only permission is `sts:GetWebIdentityToken` conditioned on `sts:IdentityTokenAudience = urn:pulumi:org:<org>` and `sts:DurationSeconds <= 300`.
  - Account-wide Outbound Web Identity Federation lookup (`aws.iam.getOutboundWebIdentityFederationOutput` via `@pulumi/aws`, since Cloud Control does not expose it yet).
  - Lookup of the existing `https://api.pulumi.com/oidc` IAM OIDC provider (`aws-native.iam.getOidcProviderOutput`).
  - Target human AWS IAM role (`aws-native.iam.Role`, `esc-target`) trusting `https://api.pulumi.com/oidc` only for direct human opens (`rootEnvironment.name` + `currentEnvironment.name` matching `<escProject>/<humanEscEnvironment>`, default `aws-login/sandbox-admin`, with `pulumi.token.type` of `personal` or `web`).
  - Two-boundary permissions architecture (`aws-native.iam.ManagedPolicy`):
    - **Workload boundary** (`agent-sandbox-workload-boundary`): attached to every agent-created workload role, allowing normal AWS services and read-only IAM metadata while denying all `iam:*` writes, `sts:AssumeRole`/federation, CloudFormation/CodeBuild/CodePipeline/StepFunctions, commercial commitments/Marketplace, irreversible locks (including S3 Object Lock and Compliance retention), audit-trail/security-tool disabling, network-escape links, unapproved Regions (`aws:RequestedRegion` API endpoints), and cross-Region S3 bucket creation (`s3:LocationConstraint`).
    - **Provisioner boundary** (`agent-sandbox-provisioner-boundary`): attached to `esc-agent-target`, inheriting the workload guardrails, allowing narrow Cloud Control API single-resource CRUD actions (`cloudformation:*Resource*`, for `aws-native`, while keeping CloudFormation stacks/StackSets denied), and scoping IAM role, managed-policy, and instance-profile mutations strictly to the `/sandbox-agent/` IAM path (`arn:aws:iam::<acct>:{role,policy,instance-profile}/sandbox-agent/*`), requiring `iam:PermissionsBoundary = workloadBoundaryArn` on created/modified roles, restricting `iam:CreateServiceLinkedRole` via `iam:AWSServiceName`, and protecting control-plane/bootstrap/human/agent roles and boundary policies.
  - Bounded agent AWS IAM role (`aws-native.iam.Role`, `esc-agent-target`) with `agent-sandbox-provisioner-boundary` attached, trusting only agent team tokens opening `<escProject>/<agentEscEnvironment>` (default `aws-login/sandbox-agent`) directly (`rootEnvironment.name` + `currentEnvironment.name`).
- **Pulumi Cloud (`@pulumi/pulumiservice`)**
  - Dedicated agent team (`pulumiservice.Team`).
  - `pulumiservice.OidcIssuer` trusting the AWS account's outbound federation issuer URL and allowing the agent bootstrap role ARN (`sub`) to exchange for team tokens (with `maxExpirationSeconds: 900`).
  - Human-only ESC environment (`aws-login/sandbox-admin` by default) and bounded agent ESC environment (`aws-login/sandbox-agent` by default) configured with `fn::open::aws-login` and `subjectAttributes`.
  - Policy configuration ESC environment (`policy/agent-sandbox-config` by default) exporting `policyConfig` for every rule in `pulumi-agent-sandbox` (`IAM-002`, `IAM-012`, `INTEGRATION-001`–`003`, and `callerExemption` bound to `${context.pulumi.token.type}`, `${context.pulumi.user.login}`, and `exemptPersonalUsers`). Make sure `local-agents` has only `Open` access on `policy/agent-sandbox-config` and no policy-group or policy-pack admin permissions.
  - Scoped `pulumiservice.TeamEnvironmentPermission` granting the agent team `open` access (up to `2h`, matching `pulumi env run`'s default lifetime; AWS sessions remain capped at `1h` in the environment YAML) on the agent AWS-login and policy-config ESC environments.

### Prerequisites outside this stack

- AWS account-wide Outbound Web Identity Federation enabled.
- An existing `https://api.pulumi.com/oidc` IAM OIDC provider in the AWS account with audience `aws:<org>`.
- (Optional / org-wide) AWS IAM OIDC Trusted Identity Propagation (TIP) configured on `api.pulumi.com/oidc` if you want `aws:OriginIdentity/Subject` populated across downstream role assumptions and CloudTrail.
- `credsd` installed on each developer or agent workstation.

## ESC `subjectAttributes` and AWS TIP attribution

Configure `fn::open::aws-login` with explicit `subjectAttributes` so Pulumi Cloud encodes caller identity into the signed OIDC `sub` claim:

```yaml
values:
  aws:
    login:
      fn::open::aws-login:
        oidc:
          duration: 1h
          roleArn: arn:aws:iam::<account-id>:role/<target-role>
          sessionName: pulumi-esc-session
          subjectAttributes:
            - rootEnvironment.name
            - currentEnvironment.name
            - pulumi.user.login
            - pulumi.token.type
            - pulumi.token.team # omitted on the human environment
```

Pulumi formats `sub` as:

```text
pulumi:environments:pulumi.organization.login:<org>:rootEnvironment.name:<project>/<env>:currentEnvironment.name:<project>/<env>:pulumi.user.login:<login>:pulumi.token.type:<type>[:pulumi.token.team:<team>]
```

- When a **human** opens the environment, `pulumi.user.login` is their Pulumi username.
- When an **agent** opens it with a team token, `pulumi.user.login` resolves to `team-account:<uuid>`, and `pulumi.token.type` / `pulumi.token.team` identify the team token and agent team. (Because `team-account:<uuid>` contains `:`, which AWS STS rejects in `roleSessionName`, `sessionName` is kept static as `pulumi-esc-session`.)
- With IAM OIDC TIP configured on `https://api.pulumi.com/oidc` (`SubjectSourceKey: "sub"`), AWS STS binds that verified `sub` into the immutable `aws:OriginIdentity/Subject` context key on the resulting AWS session.
- **Propagation boundary:** TIP context starts fresh at the ESC `AssumeRoleWithWebIdentity` call (it does not carry across Pulumi Cloud from the agent's initial `sts:GetWebIdentityToken` session). From there, AWS STS carries it automatically across downstream role assumptions within the same AWS Organization and records it in CloudTrail.

## Local workstation setup

### 1. Install `credsd`

On Apple Silicon macOS (official signed release from [aws/credential-daemon releases](https://github.com/aws/credential-daemon/releases)):

```sh
installer -pkg credsd-macos-aarch64.pkg -target CurrentUserHomeDirectory
credsd status
```

On Linux or macOS source builds, install `credsd` and `creds` into `/usr/local/bin` and run `sudo credsd install`.

### 2. Bootstrap the agent's AWS credential

Bootstrap the minimal IAM Roles Anywhere credential in `credsd` from stack outputs (never hand-edit `credentials.toml` or `config.toml`). The temporary cert/key files are deleted immediately after `credsd` seals the private key:

```sh
(
  set -euo pipefail
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT

  pulumi -C identity stack output agentClientCertPem > "$tmp/client.crt"
  pulumi -C identity stack output --show-secrets agentClientPrivateKeyPem > "$tmp/client.key"
  chmod 600 "$tmp/client.key"

  creds bootstrap --credential agent-pulumi-bootstrap aws-roles-anywhere \
    --trust-anchor-arn "$(pulumi -C identity stack output rolesAnywhereTrustAnchorArn)" \
    --profile-arn "$(pulumi -C identity stack output rolesAnywhereProfileArn)" \
    --role-arn "$(pulumi -C identity stack output agentBootstrapRoleArn)" \
    --certificate "$tmp/client.crt" \
    --private-key "$tmp/client.key" \
    --region us-east-2 \
    --duration-seconds 900 \
    --identity-type agent
)
```

Add an AWS CLI profile in `~/.aws/config`. `sts_regional_endpoints = regional` is required because `GetWebIdentityToken` is not available on the global STS endpoint:

```ini
[profile agent-pulumi-bootstrap]
credential_process = creds get --credential agent-pulumi-bootstrap --format credential-process
region = us-east-2
sts_regional_endpoints = regional
```

### 3. Configure the Pulumi credential helper

Use [pulumi-agent-credential-helper.sh](../scripts/pulumi-agent-credential-helper.sh) with `PULUMI_CREDENTIAL_HELPER` and `PULUMI_AGENT_ORG` rather than setting `PULUMI_ACCESS_TOKEN` or running `pulumi login --oidc-token`. Setting `PULUMI_ACCESS_TOKEN` causes the Pulumi CLI to persist that token into `~/.pulumi/credentials.json` (overwriting your personal login), whereas `PULUMI_CREDENTIAL_HELPER` keeps the short-lived team token strictly in memory and refreshes it automatically before expiry.

Either export it in an agent's environment:

```sh
export PULUMI_AGENT_ORG="<org>"
export PULUMI_CREDENTIAL_HELPER="$PWD/scripts/pulumi-agent-credential-helper.sh"
pulumi whoami -v
pulumi env open "<org>/aws-login/sandbox-agent"
pulumi env run "<org>/aws-login/sandbox-agent" -- aws sts get-caller-identity
```

Or wrap individual commands with a shell helper:

```sh
pulumi-as-agent() {
  PULUMI_AGENT_ORG="<org>" \
  PULUMI_CREDENTIAL_HELPER="/path/to/pulumi-agent-sandbox/scripts/pulumi-agent-credential-helper.sh" \
    "$@"
}

pulumi-as-agent pulumi env open "<org>/aws-login/sandbox-agent"
pulumi-as-agent pulumi env run "<org>/aws-login/sandbox-agent" -- pulumi preview
```

Optional overrides for the helper script (aside from required `PULUMI_AGENT_ORG`): `PULUMI_AGENT_TEAM` (default `local-agents`), `PULUMI_AGENT_AWS_PROFILE` (`agent-pulumi-bootstrap`), `PULUMI_AGENT_AWS_REGION` (`us-east-2`), and `PULUMI_AGENT_BACKEND_URL` (`https://api.pulumi.com`).

## Security boundaries and caveats

- **Minimal bootstrap role:** Keep the AWS role stored in `credsd` limited strictly to `sts:GetWebIdentityToken` for `urn:pulumi:org:<org>` with a 300-second max duration. Compromising that role then yields at most a 15-minute token for the restricted Pulumi agent team.
- **Shared role ARN in `sub`:** In default `AWSIdentity` mode, `GetWebIdentityToken` sets `sub` to the IAM role ARN (not the `assumed-role` session ARN), so anyone assuming the same bootstrap role maps to the same Pulumi team policy.
- **Shared-account residual risk:** Scoping IAM role, policy, and instance-profile mutations to `/sandbox-agent/*` prevents IAM privilege escalation and `iam:PassRole` abuse against coworkers' IAM roles, and denying `sts:AssumeRole` blocks role chaining. However, in a shared account containing arbitrary pre-existing coworker workloads, broad non-IAM permissions inside the boundary (for example `lambda:UpdateFunctionCode`, `ssm:SendCommand`, or `ecs:ExecuteCommand`) can still modify or invoke existing coworker workloads under their already-attached roles without triggering `iam:PassRole`. Move to a dedicated sandbox AWS account when full isolation from coworker workloads is required.
- **`credsd` preview status:** `credsd` is a pre-release preview; CLI flags, socket API, and on-disk formats may change without a migration path. Overwriting or removing stored credentials in `credsd` is gated on Touch ID (macOS) or `sudo creds request approve <id>` (Linux).

## Validation and deployment

See [Pulumi.example.yaml](./Pulumi.example.yaml) for all optional stack configuration keys (including `exemptPersonalUsers` for humans allowed to bypass the policy pack via `callerExemption`, which defaults to empty/fail-closed).

Inside `identity/` (or run `npm test` from the repository root):

```sh
npm run check
pulumi preview --diff
```

To deploy `policy/agent-sandbox-config`, build and publish `pulumi-agent-sandbox`, and attach the ESC environment to your organization's `default-policy-group`:

```sh
pulumi -C identity up
(cd policy && npm run build:pack)
(cd policy/dist && pulumi policy publish <org>)
pulumi policy enable <org>/pulumi-agent-sandbox latest \
  --config <(echo '{"environments":["policy/agent-sandbox-config"]}')
```
