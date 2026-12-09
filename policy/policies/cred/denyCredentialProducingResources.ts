import type { ResourceValidationPolicy } from "@pulumi/policy";

import { readOptionalProperty } from "../readProperty";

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
 * `CRED-006` denies credential-producing forms of otherwise allowed resource types.
 *
 * `EXEC-003` owns unconditional credential-producing resource-type denials.
 */
export const denyCredentialProducingResources: ResourceValidationPolicy = {
    name: "cred-006-deny-credential-producing-resources",
    description: "Allowed resource types must not enable credential-producing input forms.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Disable `generateSecret` on Cognito user pool clients, disable `getPasswordData` on EC2 instances, and provide `publicKeyMaterial` on AWS Native EC2 key pairs instead of generating private key material.",
    /**
     * Reports unsafe conditional credential-producing forms.
     */
    validateResource: (args, reportViolation) => {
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
