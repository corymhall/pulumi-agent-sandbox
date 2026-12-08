import type { ResourceValidationPolicy } from "@pulumi/policy";

import { isPropertyConfigured, readOptionalProperty } from "../readProperty";

/**
 * Provider property names that configure custom AWS service endpoints or HTTP transport overrides.
 */
export const customEndpointProviderProperties: Readonly<Record<string, readonly string[]>> = {
    aws: ["endpoints", "httpProxy", "httpsProxy", "noProxy", "customCaBundle", "insecure"],
    "aws-native": ["endpoints", "insecure"],
};

/**
 * `TARGET-004` denies custom endpoint configuration on supported AWS providers.
 */
export const denyCustomAwsServiceEndpoints: ResourceValidationPolicy = {
    name: "target-004-deny-custom-aws-service-endpoints",
    description: "AWS providers must use standard AWS service endpoints.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        "Remove custom `endpoints`, proxy (`httpProxy`, `httpsProxy`, `noProxy`), `customCaBundle`, and `insecure` overrides from `aws` and `aws-native` provider configurations.",
    /**
     * Reports configured endpoint override inputs on supported provider resources.
     */
    validateResource: (args, reportViolation) => {
        const [pulumiPackage, moduleName, providerPackage] = args.type.split(":");
        if (pulumiPackage !== "pulumi" || moduleName !== "providers" || !providerPackage) {
            return;
        }

        const endpointProperties = customEndpointProviderProperties[providerPackage];
        if (!endpointProperties) {
            return;
        }

        for (const propertyName of endpointProperties) {
            if (propertyName === "insecure") {
                const value = readOptionalProperty(args.props, propertyName);
                if (value !== undefined && value !== false) {
                    reportViolation(
                        `TARGET-004: Provider '${args.name}' must not configure custom endpoint property '${propertyName}'.`,
                    );
                }
                continue;
            }
            if (isPropertyConfigured(args.props, propertyName)) {
                reportViolation(
                    `TARGET-004: Provider '${args.name}' must not configure custom endpoint property '${propertyName}'.`,
                );
            }
        }
    },
};
