import type { ResourceValidationPolicy } from "@pulumi/policy";

import { isPropertyConfigured } from "../readProperty";

/**
 * Provider inputs that select or contain an AWS credential source.
 */
export const prohibitedProviderAuthenticationProperties: Readonly<Record<string, readonly string[]>> = {
    aws: [
        "accessKey",
        "assumeRole",
        "assumeRoles",
        "assumeRoleWithWebIdentity",
        "ec2MetadataServiceEndpoint",
        "ec2MetadataServiceEndpointMode",
        "profile",
        "secretKey",
        "sharedConfigFiles",
        "sharedCredentialsFile",
        "sharedCredentialsFiles",
        "token",
        "webIdentityToken",
        "webIdentityTokenFile",
    ],
    "aws-native": ["accessKey", "assumeRole", "profile", "roleArn", "secretKey", "sharedCredentialsFile", "token"],
};

/**
 * `TARGET-003` requires supported AWS providers to use process environment credentials.
 */
export const requireEnvironmentAwsCredentials: ResourceValidationPolicy = {
    name: "target-003-require-environment-aws-credentials",
    description: "AWS providers must use credentials supplied through the process environment.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Remove static keys, tokens, profiles, shared credential/config files, assume-role, and metadata endpoint properties from AWS provider inputs so credentials come exclusively from the trusted runner environment.",
    /**
     * Reports configured authentication inputs on supported provider resources.
     */
    validateResource: (args, reportViolation) => {
        const [pulumiPackage, moduleName, providerPackage] = args.type.split(":");
        if (pulumiPackage !== "pulumi" || moduleName !== "providers" || !providerPackage) {
            return;
        }

        const prohibitedProperties = prohibitedProviderAuthenticationProperties[providerPackage];
        if (!prohibitedProperties) {
            return;
        }

        for (const propertyName of prohibitedProperties) {
            if (isPropertyConfigured(args.props, propertyName)) {
                reportViolation(
                    `TARGET-003: Provider '${args.name}' must not configure authentication property '${propertyName}'. ` +
                        "Supply AWS credentials through the trusted runner environment.",
                );
            }
        }
    },
};
