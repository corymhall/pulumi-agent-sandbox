import * as aws from '@pulumi/aws';
import * as awsNative from '@pulumi/aws-native';
import * as pulumi from '@pulumi/pulumi';
import * as pulumiservice from '@pulumi/pulumiservice';
import * as tls from '@pulumi/tls';
import {
  approvedAwsRegions as defaultApprovedAwsRegions,
  defaultAllowedServicePrincipals,
  defaultSandboxIamPathPrefix,
  defaultSandboxNamePrefix,
  sandboxPolicyNames,
} from '../shared/sandboxDefaults';

const organization = pulumi.getOrganization();
const stack = pulumi.getStack();
const identityConfig = new pulumi.Config();
const rawRegion = identityConfig.get('region') ?? 'us-east-2';
const awsNativeRegion = Object.values(awsNative.Region).find((entry) => entry === rawRegion);
const classicAwsRegion = Object.values(aws.Region).find((entry) => entry === rawRegion);
if (!awsNativeRegion || !classicAwsRegion) {
  throw new Error(`Unsupported AWS region configured: ${rawRegion}`);
}
const escProject = identityConfig.get('escProject') ?? 'aws-login';
const escEnvironment = identityConfig.get('humanEscEnvironment') ?? 'sandbox-admin';
const agentEscEnvironment = identityConfig.get('agentEscEnvironment') ?? 'sandbox-agent';
const policyConfigEscProject = identityConfig.get('policyConfigEscProject') ?? 'policy';
const policyConfigEscEnvironment =
  identityConfig.get('policyConfigEscEnvironment') ?? 'agent-sandbox-config';
const agentTeamNameConfig = identityConfig.get('agentTeamName') ?? 'local-agents';
const agentCertCommonName = identityConfig.get('agentCertCommonName') ?? 'local-agent';
const caCommonName = identityConfig.get('caCommonName') ?? `agent-sandbox-agent-ca-${stack}`;
const oidcIssuerName = identityConfig.get('oidcIssuerName') ?? `agent-sandbox-aws-${stack}`;
const sandboxIamPathPrefix =
  identityConfig.get('sandboxIamPathPrefix') ?? defaultSandboxIamPathPrefix;
const sandboxNamePrefix = identityConfig.get('sandboxNamePrefix') ?? defaultSandboxNamePrefix;
const provisionerBoundaryPolicyName = `pulumi-agent-sandbox-provisioner-boundary-${stack}`;
const workloadBoundaryPolicyName = `pulumi-agent-sandbox-workload-boundary-${stack}`;
const agentTargetRoleName = `pulumi-agent-sandbox-${stack}`;
const approvedAwsRegions = identityConfig.getObject<string[]>('approvedAwsRegions') ?? [
  ...defaultApprovedAwsRegions,
];
// Fails closed by default: only explicitly configured personal Pulumi logins bypass the policy pack.
const exemptPersonalUsers = identityConfig.getObject<string[]>('exemptPersonalUsers') ?? [];
const allowedServicePrincipals = identityConfig.getObject<string[]>('allowedServicePrincipals') ?? [
  ...defaultAllowedServicePrincipals,
];
const defaultTags = identityConfig.getObject<Record<string, string>>('defaultTags');
const providerDefaultTags =
  defaultTags && Object.keys(defaultTags).length > 0 ? { defaultTags: { tags: defaultTags } } : {};

const awsNativeProvider = new awsNative.Provider('aws-native', {
  region: awsNativeRegion,
  ...providerDefaultTags,
});

// Classic AWS provider is used only for getOutboundWebIdentityFederationOutput, which is not yet
// exposed in Cloud Control / aws-native.
const awsProvider = new aws.Provider('aws', {
  region: classicAwsRegion,
  ...providerDefaultTags,
});

// Local PKI + IAM Roles Anywhere trust anchor so credsd can seal a minimal AWS role
// without relying on IAM Identity Center permission sets or static IAM user access keys.
const agentCaKey = new tls.PrivateKey('agent-bootstrap-ca-key', {
  algorithm: 'ECDSA',
  ecdsaCurve: 'P256',
});

const agentCaCert = new tls.SelfSignedCert('agent-bootstrap-ca-cert', {
  privateKeyPem: agentCaKey.privateKeyPem,
  isCaCertificate: true,
  setSubjectKeyId: true,
  setAuthorityKeyId: true,
  validityPeriodHours: 24 * 365 * 5,
  earlyRenewalHours: 24 * 30,
  subject: {
    commonName: caCommonName,
    organization,
  },
  allowedUses: ['cert_signing', 'crl_signing'],
});

const agentClientKey = new tls.PrivateKey('agent-bootstrap-client-key', {
  algorithm: 'ECDSA',
  ecdsaCurve: 'P256',
});

const agentClientCsr = new tls.CertRequest('agent-bootstrap-client-csr', {
  privateKeyPem: agentClientKey.privateKeyPem,
  subject: {
    commonName: agentCertCommonName,
    organization,
  },
});

const agentClientCert = new tls.LocallySignedCert('agent-bootstrap-client-cert', {
  certRequestPem: agentClientCsr.certRequestPem,
  caPrivateKeyPem: agentCaKey.privateKeyPem,
  caCertPem: agentCaCert.certPem,
  setSubjectKeyId: true,
  validityPeriodHours: 24 * 365,
  earlyRenewalHours: 24 * 30,
  allowedUses: ['digital_signature', 'client_auth'],
});

const rolesAnywhereTrustAnchor = new awsNative.rolesanywhere.TrustAnchor(
  'agent-bootstrap-trust-anchor',
  {
    enabled: true,
    source: {
      sourceType: awsNative.rolesanywhere.TrustAnchorType.CertificateBundle,
      sourceData: {
        x509CertificateData: agentCaCert.certPem,
      },
    },
  },
  { provider: awsNativeProvider },
);

const agentBootstrapRole = new awsNative.iam.Role(
  'agent-bootstrap',
  {
    assumeRolePolicyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Service: 'rolesanywhere.amazonaws.com' },
          Action: ['sts:AssumeRole', 'sts:TagSession', 'sts:SetSourceIdentity'],
          Condition: {
            ArnEquals: {
              'aws:SourceArn': rolesAnywhereTrustAnchor.trustAnchorArn,
            },
            StringEquals: {
              'aws:PrincipalTag/x509Subject/CN': agentCertCommonName,
            },
          },
        },
      ],
    },
    policies: [
      {
        policyName: 'agent-bootstrap-outbound-oidc',
        policyDocument: {
          Version: '2012-10-17',
          Statement: [
            {
              Effect: 'Allow',
              Action: 'sts:GetWebIdentityToken',
              Resource: '*',
              Condition: {
                'ForAllValues:StringEquals': {
                  'sts:IdentityTokenAudience': `urn:pulumi:org:${organization}`,
                },
                Null: {
                  'sts:IdentityTokenAudience': 'false',
                },
                NumericLessThanEquals: {
                  'sts:DurationSeconds': 300,
                },
              },
            },
          ],
        },
      },
    ],
  },
  { provider: awsNativeProvider },
);

const rolesAnywhereProfile = new awsNative.rolesanywhere.Profile(
  'agent-bootstrap-profile',
  {
    enabled: true,
    roleArns: [agentBootstrapRole.arn],
    durationSeconds: 900,
  },
  { provider: awsNativeProvider },
);

// Pulumi Cloud team for agents, allowed to mint short-lived team tokens via AWS outbound OIDC.
const agentTeam = new pulumiservice.Team('agent-team', {
  organizationName: organization,
  name: agentTeamNameConfig,
  teamType: 'pulumi',
});

const agentTeamName = agentTeam.name.apply((name) => {
  if (!name) throw new Error('Agent team has no name');
  return name;
});

// Account-wide outbound federation must already be enabled. Look up its issuer URL here.
const outboundFederation = aws.iam.getOutboundWebIdentityFederationOutput({
  provider: awsProvider,
});

new pulumiservice.OidcIssuer(
  'aws-outbound-federation',
  {
    organization,
    name: oidcIssuerName,
    url: outboundFederation.issuerIdentifier,
    maxExpirationSeconds: 900,
    policies: [
      {
        decision: pulumiservice.AuthPolicyDecision.Allow,
        tokenType: pulumiservice.AuthPolicyTokenType.Team,
        teamName: agentTeamName,
        rules: {
          aud: `urn:pulumi:org:${organization}`,
          sub: agentBootstrapRole.arn,
        },
      },
    ],
  },
  // Pulumi Cloud populates thumbprints automatically. Preserve them on refresh.
  { ignoreChanges: ['thumbprints'] },
);

// Target AWS IAM role assumed by humans via Pulumi ESC fn::open::aws-login.
// Positively requires a direct human token (`personal` CLI or `web` console) on this environment.
const humanEscSubjectPrefix = `pulumi:environments:pulumi.organization.login:${organization}:rootEnvironment.name:${escProject}/${escEnvironment}:currentEnvironment.name:${escProject}/${escEnvironment}:`;
const agentEscSubjectPrefix = `pulumi:environments:pulumi.organization.login:${organization}:rootEnvironment.name:${escProject}/${agentEscEnvironment}:currentEnvironment.name:${escProject}/${agentEscEnvironment}:`;
const account = awsNative.getAccountIdOutput({ provider: awsNativeProvider });
const pulumiOidcProvider = awsNative.iam.getOidcProviderOutput(
  {
    arn: account.accountId.apply(
      (accountId) => `arn:aws:iam::${accountId}:oidc-provider/api.pulumi.com/oidc`,
    ),
  },
  { provider: awsNativeProvider },
);
const pulumiOidcProviderArn = pulumiOidcProvider.apply((provider) => {
  if (!provider.arn) throw new Error('IAM OIDC provider api.pulumi.com/oidc was not found');
  return provider.arn;
});

const targetRole = new awsNative.iam.Role(
  'esc-target',
  {
    assumeRolePolicyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Federated: pulumiOidcProviderArn },
          Action: 'sts:AssumeRoleWithWebIdentity',
          Condition: {
            StringEquals: {
              'api.pulumi.com/oidc:aud': `aws:${organization}`,
            },
            StringLike: {
              'api.pulumi.com/oidc:sub': [
                `${humanEscSubjectPrefix}pulumi.user.login:*:pulumi.token.type:personal`,
                `${humanEscSubjectPrefix}pulumi.user.login:*:pulumi.token.type:web`,
              ],
            },
          },
        },
      ],
    },
    managedPolicyArns: [aws.iam.ManagedPolicy.AdministratorAccess],
  },
  { provider: awsNativeProvider },
);

const computedProvisionerBoundaryArn = account.accountId.apply(
  (accountId) => `arn:aws:iam::${accountId}:policy/${provisionerBoundaryPolicyName}`,
);
const computedWorkloadBoundaryArn = account.accountId.apply(
  (accountId) => `arn:aws:iam::${accountId}:policy/${workloadBoundaryPolicyName}`,
);
const computedAgentTargetRoleArn = account.accountId.apply(
  (accountId) => `arn:aws:iam::${accountId}:role/${agentTargetRoleName}`,
);

/**
 * Service prefixes excluded from `AllowNonIamServices` across both sandbox boundaries.
 */
const deniedSandboxServiceActions = [
  'iam:*',
  'organizations:*',
  'account:*',
  'billing:*',
  'aws-portal:*',
  'sso:*',
  'identitystore:*',
  'rolesanywhere:*',
  'savingsplans:*',
  'route53domains:*',
  'directconnect:*',
  'shield:*',
  'cloudformation:*',
  'codebuild:*',
  'codedeploy:*',
  'codepipeline:*',
  'states:*',
  'cloudtrail:*',
  'budgets:*',
  'vpc-lattice:*',
  'route53profiles:*',
  'aws-marketplace:*',
];

/**
 * Builds the deny guardrails shared by both the provisioner and workload permissions boundaries.
 */
function buildSharedBoundaryDenyStatements(): aws.iam.PolicyStatement[] {
  return [
    {
      Sid: 'DenyStsEscalation',
      Effect: 'Deny',
      Action: [
        'sts:AssumeRole',
        'sts:AssumeRoleWithWebIdentity',
        'sts:AssumeRoleWithSAML',
        'sts:GetWebIdentityToken',
        'sts:GetFederationToken',
        'sts:GetSessionToken',
        'sts:SetSourceIdentity',
      ],
      Resource: '*',
    },
    {
      Sid: 'DenyCommitmentsLocksAndEscapes',
      Effect: 'Deny',
      Action: [
        'ec2:Purchase*',
        'ec2:AcceptReservedInstancesExchangeQuote',
        'ec2:ModifyReservedInstances',
        'ec2:EnableIpamOrganizationAdminAccount',
        'ec2:AllocateHosts',
        'ec2:CreateCapacityReservation*',
        'ec2:CreateVpcPeeringConnection',
        'ec2:AcceptVpcPeeringConnection',
        'ec2:CreateTransitGateway*',
        'ec2:CreateVpnConnection',
        'ec2:CreateClientVpnEndpoint',
        'rds:Purchase*',
        'redshift:Purchase*',
        'elasticache:Purchase*',
        'dynamodb:Purchase*',
        'es:Purchase*',
        'devicefarm:Purchase*',
        's3:PutObjectLegalHold',
        's3:PutObjectRetention',
        's3:PutBucketObjectLockConfiguration',
        's3-object-lambda:PutObjectLegalHold',
        's3-object-lambda:PutObjectRetention',
        'backup:PutBackupVaultLockConfiguration',
        'glacier:InitiateVaultLock',
        'glacier:CompleteVaultLock',
        'ram:CreateResourceShare',
        'ram:EnableSharingWithAwsOrganization',
        'networkmanager:*TransitGateway*',
        'events:CreatePartnerEventSource',
        'ssm:ModifyDocumentPermission',
        'wafv2:*FirewallManager*',
        'route53resolver:CreateResolverRule',
        'route53resolver:AssociateResolverRule',
        'ce:Create*',
        'config:Delete*',
        'config:StopConfigurationRecorder',
        'guardduty:Delete*',
        'guardduty:Disassociate*',
        'securityhub:Disable*',
        'securityhub:Delete*',
      ],
      Resource: '*',
    },
    {
      Sid: 'DenyUnapprovedRegions',
      Effect: 'Deny',
      Action: '*',
      Resource: '*',
      // Keeping us-east-1 in approvedAwsRegions also permits global service endpoints (IAM, STS,
      // Route53, CloudFront). Removing us-east-1 later requires a NotAction global-service exemption.
      Condition: {
        StringNotEquals: {
          'aws:RequestedRegion': approvedAwsRegions,
        },
      },
    },
    {
      Sid: 'DenyUnapprovedS3BucketRegion',
      Effect: 'Deny',
      Action: ['s3:CreateBucket'],
      Resource: '*',
      Condition: {
        StringNotEqualsIfExists: {
          's3:LocationConstraint': [...approvedAwsRegions, ''],
        },
      },
    },
  ];
}

// Workload permissions boundary attached to every role created by the agent provisioner.
// Workloads can use allowed AWS services and read IAM metadata, with zero IAM write or STS assumption rights.
const workloadBoundaryPolicy = new awsNative.iam.ManagedPolicy(
  'agent-sandbox-workload-boundary',
  {
    managedPolicyName: workloadBoundaryPolicyName,
    description:
      'Permissions boundary for agent-created workload roles (no IAM writes or STS role assumption).',
    policyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Sid: 'AllowNonIamServices',
          Effect: 'Allow',
          NotAction: deniedSandboxServiceActions,
          Resource: '*',
        },
        {
          Sid: 'AllowIamReadOnly',
          Effect: 'Allow',
          Action: ['iam:Get*', 'iam:List*', 'iam:Generate*'],
          Resource: '*',
        },
        ...buildSharedBoundaryDenyStatements(),
      ],
    },
  },
  { provider: awsNativeProvider },
);

// Provisioner permissions boundary attached to esc-agent-target. Requires all agent-created roles,
// managed policies, and instance profiles to live under /sandbox-agent/ with workloadBoundaryPolicy attached.
const provisionerBoundaryPolicy = new awsNative.iam.ManagedPolicy(
  'agent-sandbox-provisioner-boundary',
  {
    managedPolicyName: provisionerBoundaryPolicyName,
    description:
      'Path-scoped provisioner boundary for local AI agent sessions enforcing workloadBoundaryPolicy on /sandbox-agent/* roles.',
    policyDocument: pulumi
      .all([
        account.accountId,
        computedProvisionerBoundaryArn,
        computedWorkloadBoundaryArn,
        agentBootstrapRole.arn,
        targetRole.arn,
        computedAgentTargetRoleArn,
      ])
      .apply(
        ([
          accountId,
          provisionerBoundaryArn,
          workloadBoundaryArn,
          bootstrapArn,
          humanAdminArn,
          agentRoleArn,
        ]) => ({
          Version: '2012-10-17',
          Statement: [
            {
              Sid: 'AllowNonIamServices',
              Effect: 'Allow',
              NotAction: deniedSandboxServiceActions,
              Resource: '*',
            },
            {
              // Permit AWS Cloud Control API for `aws-native` while keeping CloudFormation stacks,
              // StackSets, and type registration blocked. Cloud Control invokes downstream handlers
              // under the caller's session, so this boundary still governs every underlying API call.
              Sid: 'AllowCloudControlApi',
              Effect: 'Allow',
              Action: [
                'cloudformation:CreateResource',
                'cloudformation:GetResource',
                'cloudformation:UpdateResource',
                'cloudformation:DeleteResource',
                'cloudformation:ListResources',
                'cloudformation:GetResourceRequestStatus',
                'cloudformation:ListResourceRequests',
                'cloudformation:CancelResourceRequest',
              ],
              Resource: '*',
            },
            {
              Sid: 'AllowIamRead',
              Effect: 'Allow',
              Action: ['iam:Get*', 'iam:List*', 'iam:Generate*'],
              Resource: '*',
            },
            {
              Sid: 'AllowSandboxManagedPolicies',
              Effect: 'Allow',
              Action: [
                'iam:CreatePolicy',
                'iam:DeletePolicy',
                'iam:CreatePolicyVersion',
                'iam:DeletePolicyVersion',
                'iam:SetDefaultPolicyVersion',
                'iam:TagPolicy',
                'iam:UntagPolicy',
              ],
              Resource: `arn:aws:iam::${accountId}:policy${sandboxIamPathPrefix}*`,
            },
            {
              Sid: 'AllowSandboxInstanceProfiles',
              Effect: 'Allow',
              Action: [
                'iam:CreateInstanceProfile',
                'iam:DeleteInstanceProfile',
                'iam:TagInstanceProfile',
                'iam:UntagInstanceProfile',
                'iam:AddRoleToInstanceProfile',
                'iam:RemoveRoleFromInstanceProfile',
              ],
              Resource: `arn:aws:iam::${accountId}:instance-profile${sandboxIamPathPrefix}*`,
            },
            {
              Sid: 'AllowCreateBoundedSandboxRole',
              Effect: 'Allow',
              Action: ['iam:CreateRole'],
              Resource: `arn:aws:iam::${accountId}:role${sandboxIamPathPrefix}*`,
              Condition: {
                StringEquals: {
                  'iam:PermissionsBoundary': workloadBoundaryArn,
                },
              },
            },
            {
              Sid: 'AllowManageBoundedSandboxRolePolicies',
              Effect: 'Allow',
              Action: [
                'iam:AttachRolePolicy',
                'iam:DetachRolePolicy',
                'iam:PutRolePolicy',
                'iam:DeleteRolePolicy',
                'iam:PutRolePermissionsBoundary',
              ],
              Resource: `arn:aws:iam::${accountId}:role${sandboxIamPathPrefix}*`,
              Condition: {
                StringEquals: {
                  'iam:PermissionsBoundary': workloadBoundaryArn,
                },
              },
            },
            {
              Sid: 'AllowUseAndManageSandboxRoles',
              Effect: 'Allow',
              Action: [
                'iam:PassRole',
                'iam:UpdateAssumeRolePolicy',
                'iam:DeleteRole',
                'iam:UpdateRole',
                'iam:UpdateRoleDescription',
                'iam:TagRole',
                'iam:UntagRole',
              ],
              Resource: `arn:aws:iam::${accountId}:role${sandboxIamPathPrefix}*`,
            },
            {
              Sid: 'AllowApprovedServiceLinkedRoles',
              Effect: 'Allow',
              Action: ['iam:CreateServiceLinkedRole'],
              Resource: `arn:aws:iam::${accountId}:role/aws-service-role/*`,
              Condition: {
                StringEquals: {
                  'iam:AWSServiceName': [
                    'ecs.amazonaws.com',
                    'autoscaling.amazonaws.com',
                    'spot.amazonaws.com',
                    'spotfleet.amazonaws.com',
                    'elasticloadbalancing.amazonaws.com',
                    'replication.dynamodb.amazonaws.com',
                  ],
                },
              },
            },
            {
              Sid: 'DenyBoundaryPolicyEdits',
              Effect: 'Deny',
              Action: [
                'iam:CreatePolicyVersion',
                'iam:DeletePolicy',
                'iam:DeletePolicyVersion',
                'iam:SetDefaultPolicyVersion',
                'iam:TagPolicy',
                'iam:UntagPolicy',
              ],
              Resource: [provisionerBoundaryArn, workloadBoundaryArn],
            },
            {
              Sid: 'DenyProtectedRoles',
              Effect: 'Deny',
              Action: '*',
              Resource: [
                bootstrapArn,
                humanAdminArn,
                agentRoleArn,
                'arn:aws:iam::*:role/aws-reserved/*',
                'arn:aws:iam::*:role/AWSReservedSSO*',
                'arn:aws:iam::*:role/*/AWSReservedSSO*',
                'arn:aws:iam::*:role/OrganizationAccountAccessRole',
                'arn:aws:iam::*:role/*/OrganizationAccountAccessRole',
                'arn:aws:iam::*:role/AWSControlTowerExecution',
                'arn:aws:iam::*:role/*/AWSControlTowerExecution',
                'arn:aws:iam::*:role/stacksets-exec-*',
                'arn:aws:iam::*:role/*/stacksets-exec-*',
              ],
            },
            ...buildSharedBoundaryDenyStatements(),
          ],
        }),
      ),
  },
  { provider: awsNativeProvider },
);

const agentTargetRole = new awsNative.iam.Role(
  'esc-agent-target',
  {
    roleName: agentTargetRoleName,
    assumeRolePolicyDocument: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Federated: pulumiOidcProviderArn },
          Action: 'sts:AssumeRoleWithWebIdentity',
          Condition: {
            StringEquals: {
              'api.pulumi.com/oidc:aud': `aws:${organization}`,
            },
            StringLike: {
              'api.pulumi.com/oidc:sub': pulumi.interpolate`${agentEscSubjectPrefix}pulumi.user.login:*:pulumi.token.type:team:pulumi.token.team:${agentTeamName}`,
            },
          },
        },
      ],
    },
    managedPolicyArns: [aws.iam.ManagedPolicy.AdministratorAccess],
    permissionsBoundary: provisionerBoundaryPolicy.policyArn,
  },
  { provider: awsNativeProvider },
);

/**
 * Builds an ESC environment YAML asset that logs into `roleArn` via Pulumi OIDC.
 */
function buildAwsLoginEnvironmentYaml(
  roleArn: pulumi.Output<string>,
  includeTeamAttribute: boolean,
): pulumi.Output<pulumi.asset.StringAsset> {
  const subjectAttributes = [
    'rootEnvironment.name',
    'currentEnvironment.name',
    'pulumi.user.login',
    'pulumi.token.type',
    ...(includeTeamAttribute ? ['pulumi.token.team'] : []),
  ];
  return roleArn.apply(
    (arn) =>
      new pulumi.asset.StringAsset(
        [
          'values:',
          '  aws:',
          '    login:',
          '      fn::open::aws-login:',
          '        oidc:',
          '          duration: 1h',
          `          roleArn: ${arn}`,
          '          sessionName: pulumi-esc-session',
          '          subjectAttributes:',
          ...subjectAttributes.map((attribute) => `            - ${attribute}`),
          '  environmentVariables:',
          '    AWS_ACCESS_KEY_ID: ${aws.login.accessKeyId}',
          '    AWS_SECRET_ACCESS_KEY: ${aws.login.secretAccessKey}',
          '    AWS_SESSION_TOKEN: ${aws.login.sessionToken}',
          `    AWS_REGION: ${rawRegion}`,
          '',
        ].join('\n'),
      ),
  );
}

/**
 * Builds the ESC `policyConfig` environment YAML supplying trusted sandbox policy settings and
 * caller identity metadata for `pulumi-agent-sandbox`.
 */
function buildPolicyConfigEnvironmentYaml(
  accountId: pulumi.Output<string>,
  workloadBoundaryArn: pulumi.Output<string>,
): pulumi.Output<pulumi.asset.StringAsset> {
  return pulumi.all([accountId, workloadBoundaryArn]).apply(([acctId, boundaryArn]) => {
    const policyLines: string[] = [];
    for (const policyName of sandboxPolicyNames) {
      policyLines.push(`    ${policyName}:`);
      if (policyName === 'iam-002-require-bounded-iam-resources') {
        policyLines.push(`      permissionsBoundaryArn: ${JSON.stringify(boundaryArn)}`);
        policyLines.push(`      iamPathPrefix: ${JSON.stringify(sandboxIamPathPrefix)}`);
      } else if (policyName === 'iam-012-restrict-role-trust') {
        policyLines.push('      allowedServicePrincipals:');
        for (const principal of allowedServicePrincipals) {
          policyLines.push(`        - ${JSON.stringify(principal)}`);
        }
      } else if (
        policyName === 'integration-001-allow-s3-lambda-invocation' ||
        policyName === 'integration-002-allow-eventbridge-lambda-invocation' ||
        policyName === 'integration-003-allow-sns-sqs-delivery'
      ) {
        policyLines.push(`      sandboxAccountId: ${JSON.stringify(acctId)}`);
        policyLines.push(`      sandboxNamePrefix: ${JSON.stringify(sandboxNamePrefix)}`);
      }
      policyLines.push('      callerExemption: ${callerContext}');
    }

    const exemptUserLines =
      exemptPersonalUsers.length === 0
        ? ['    exemptPersonalUsers: []']
        : [
            '    exemptPersonalUsers:',
            ...exemptPersonalUsers.map((user) => `      - ${JSON.stringify(user)}`),
          ];

    return new pulumi.asset.StringAsset(
      [
        'values:',
        '  callerContext:',
        '    tokenType: ${context.pulumi.token.type}',
        '    userLogin: ${context.pulumi.user.login}',
        ...exemptUserLines,
        '  policyConfig:',
        ...policyLines,
        '',
      ].join('\n'),
    );
  });
}

// Human-only ESC environment vending temporary AWS credentials (aliased from agent-esc-env to migrate in place).
const humanEscEnv = new pulumiservice.Environment(
  'human-esc-env',
  {
    organization,
    project: escProject,
    name: escEnvironment,
    yaml: buildAwsLoginEnvironmentYaml(targetRole.arn, false),
  },
  { aliases: [{ name: 'agent-esc-env' }] },
);

// Dedicated bounded ESC environment for local AI agents.
const agentEscEnv = new pulumiservice.Environment('sandbox-agent-esc-env', {
  organization,
  project: escProject,
  name: agentEscEnvironment,
  yaml: buildAwsLoginEnvironmentYaml(agentTargetRole.arn, true),
});

new pulumiservice.TeamEnvironmentPermission('agent-esc-open', {
  organization,
  project: agentEscEnv.project,
  environment: agentEscEnv.name,
  team: agentTeamName,
  permission: pulumiservice.EnvironmentPermission.Open,
  maxOpenDuration: '2h',
});

// Policy configuration ESC environment opened by Pulumi Cloud Policy Group evaluations.
const policyConfigEscEnv = new pulumiservice.Environment('sandbox-policy-config-esc-env', {
  organization,
  project: policyConfigEscProject,
  name: policyConfigEscEnvironment,
  yaml: buildPolicyConfigEnvironmentYaml(account.accountId, workloadBoundaryPolicy.policyArn),
});

new pulumiservice.TeamEnvironmentPermission('agent-policy-config-esc-open', {
  organization,
  project: policyConfigEscEnv.project,
  environment: policyConfigEscEnv.name,
  team: agentTeamName,
  permission: pulumiservice.EnvironmentPermission.Open,
  maxOpenDuration: '2h',
});

export { agentTeamName, organization, sandboxIamPathPrefix };
export const agentBootstrapRoleArn = agentBootstrapRole.arn;
export const rolesAnywhereTrustAnchorArn = rolesAnywhereTrustAnchor.trustAnchorArn;
export const rolesAnywhereProfileArn = rolesAnywhereProfile.profileArn;
export const agentClientCertPem = agentClientCert.certPem;
export const agentClientPrivateKeyPem = pulumi.secret(agentClientKey.privateKeyPem);
export const outboundIssuerUrl = outboundFederation.issuerIdentifier;
export const targetRoleArn = targetRole.arn;
export const agentTargetRoleArn = agentTargetRole.arn;
export const provisionerBoundaryPolicyArn = provisionerBoundaryPolicy.policyArn;
export const workloadBoundaryPolicyArn = workloadBoundaryPolicy.policyArn;
export const escEnvironmentName = pulumi.interpolate`${humanEscEnv.project}/${humanEscEnv.name}`;
export const agentEscEnvironmentName = pulumi.interpolate`${agentEscEnv.project}/${agentEscEnv.name}`;
export const policyConfigEscEnvironmentName = pulumi.interpolate`${policyConfigEscEnv.project}/${policyConfigEscEnv.name}`;
export { pulumiOidcProviderArn };
