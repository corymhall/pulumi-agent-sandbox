import type { ResourceValidationPolicy } from "@pulumi/policy";

import { readOptionalProperty } from "../readProperty";

/**
 * Resource types that always create or expose an agent-usable credential.
 */
export const credentialProducingResourceTypes = [
    "aws:amplify/webhook:Webhook",
    "aws:apigateway/apiKey:ApiKey",
    "aws:appsync/apiKey:ApiKey",
    "aws:codebuild/webhook:Webhook",
    "aws:codepipeline/webhook:Webhook",
    "aws:cognito/managedUserPoolClient:ManagedUserPoolClient",
    "aws:ec2/vpnConnection:VpnConnection",
    "aws:grafana/workspaceApiKey:WorkspaceApiKey",
    "aws:grafana/workspaceServiceAccountToken:WorkspaceServiceAccountToken",
    "aws:iam/accessKey:AccessKey",
    "aws:iam/serviceSpecificCredential:ServiceSpecificCredential",
    "aws:iam/userLoginProfile:UserLoginProfile",
    "aws:iot/certificate:Certificate",
    "aws:lightsail/bucketAccessKey:BucketAccessKey",
    "aws:lightsail/keyPair:KeyPair",
    "aws:wafv2/apiKey:ApiKey",
    "aws-native:apigateway:ApiKey",
    "aws-native:codepipeline:Webhook",
    "aws-native:ivs:StreamKey",
    "aws-native:location:ApiKey",
    "aws-native:route53globalresolver:AccessToken",
] as const;

/**
 * Set form of the unconditional credential-producing resource inventory.
 */
const credentialProducingResourceTypeSet: ReadonlySet<string> = new Set(credentialProducingResourceTypes);

/**
 * Conditional resource forms keyed by the Boolean input that enables secret generation.
 */
const secretGeneratingFlagByResourceType: Readonly<Record<string, string>> = {
    "aws:cognito/userPoolClient:UserPoolClient": "generateSecret",
    "aws:ec2/instance:Instance": "getPasswordData",
    "aws:ec2/spotInstanceRequest:SpotInstanceRequest": "getPasswordData",
    "aws-native:cognito:UserPoolClient": "generateSecret",
};

/**
 * Reports a violation when a resource enables its credential-producing input.
 */
function validateSecretGeneratingFlag(
    resourceType: string,
    props: Record<string, unknown>,
    propertyName: string,
    reportViolation: (message: string) => void,
): void {
    const value = readOptionalProperty(props, propertyName);
    if (value !== undefined && value !== false) {
        reportViolation(
            `CRED-006: Resource type '${resourceType}' must not enable credential-producing property '${propertyName}'.`,
        );
    }
}

/**
 * Requires caller-supplied public material so AWS Native does not generate a private key.
 */
function validateNativeEc2KeyPair(props: Record<string, unknown>, reportViolation: (message: string) => void): void {
    const publicKeyMaterial = readOptionalProperty(props, "publicKeyMaterial");
    if (typeof publicKeyMaterial !== "string" || publicKeyMaterial.length === 0) {
        reportViolation(
            "CRED-006: Resource type 'aws-native:ec2:KeyPair' must configure non-empty 'publicKeyMaterial'; " +
                "provider-generated private key material is not permitted.",
        );
    }
}

/**
 * `CRED-006` denies unconditional and conditional credential-producing resources.
 */
export const denyCredentialProducingResources: ResourceValidationPolicy = {
    name: "cred-006-deny-credential-producing-resources",
    description: "Managed resources must not create or expose agent-usable credentials.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Reports unconditional credential producers and unsafe conditional forms.
     */
    validateResource: (args, reportViolation) => {
        if (credentialProducingResourceTypeSet.has(args.type)) {
            reportViolation(
                `CRED-006: Resource type '${args.type}' can create or expose agent-usable credentials and is not permitted.`,
            );
            return;
        }

        const secretGeneratingProperty = secretGeneratingFlagByResourceType[args.type];
        if (secretGeneratingProperty) {
            validateSecretGeneratingFlag(args.type, args.props, secretGeneratingProperty, reportViolation);
            return;
        }

        if (args.type === "aws-native:ec2:KeyPair") {
            validateNativeEc2KeyPair(args.props, reportViolation);
        }
    },
};
