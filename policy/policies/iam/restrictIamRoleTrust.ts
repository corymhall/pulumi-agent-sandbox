import type { ResourceValidationPolicy } from "@pulumi/policy";

import type { ConfiguredValidationArgs, ConfiguredValidationPolicy } from "../configuredValidation";
import { readOptionalProperty } from "../readProperty";
import {
    serviceTrustConfigSchemaProperties,
    validateServiceTrustPolicy,
    type ServiceTrustConfig,
} from "./policyDocument";

/**
 * Trust-policy input property for each supported IAM role resource type.
 */
const trustPolicyPropertyByResourceType: Readonly<Record<string, string>> = {
    "aws:iam/role:Role": "assumeRolePolicy",
    "aws-native:iam:Role": "assumeRolePolicyDocument",
};

/**
 * `IAM-012` restricts role trust to configured AWS service principals and `sts:AssumeRole`.
 */
export const restrictIamRoleTrust: ConfiguredValidationPolicy<ServiceTrustConfig> = {
    name: "iam-012-restrict-role-trust",
    description: "IAM role trust policies must use approved AWS service principals.",
    enforcementLevel: "mandatory",
    severity: "critical",
    remediationSteps:
        'For each `Allow` statement in the IAM role trust policy, use `Action: "sts:AssumeRole"` and one or more configured AWS service principals without negated fields (`NotAction`, `NotPrincipal`, `NotResource`) or AWS/federated principals; explicit `Deny` statements may remain.',
    configSchema: { properties: { ...serviceTrustConfigSchemaProperties } },
    /**
     * Locates each supported role trust policy and validates its principals.
     */
    validateResource: (args: ConfiguredValidationArgs<ServiceTrustConfig>, reportViolation) => {
        const propertyName = trustPolicyPropertyByResourceType[args.type];
        if (!propertyName) {
            return;
        }

        const policy = readOptionalProperty(args.props, propertyName);
        if (policy === undefined) {
            reportViolation(`IAM-012: Resource type '${args.type}' must have a role trust policy.`);
            return;
        }
        validateServiceTrustPolicy(args, policy, reportViolation);
    },
} satisfies ResourceValidationPolicy;
