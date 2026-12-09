import type {
    PolicyConfigSchema,
    ReportViolation,
    ResourceValidation,
    ResourceValidationArgs,
    ResourceValidationPolicy,
    StackValidationArgs,
    StackValidationPolicy,
} from "@pulumi/policy";

import type {
    ConfiguredRemediationPolicy,
    ConfiguredValidationArgs,
    ConfiguredValidationPolicy,
} from "./configuredValidation";
import { isPropertyRecord, readOptionalProperty } from "./readProperty";

/**
 * JSON schema type for one policy configuration property.
 */
type PolicyConfigJSONSchema = PolicyConfigSchema["properties"][string];

/**
 * Stack validation arguments with a fixed trusted configuration contract.
 */
export type ConfiguredStackValidationArgs<TConfig extends object> = Omit<StackValidationArgs, "getConfig"> & {
    /**
     * Returns this policy's trusted configuration rather than a caller-selected generic type.
     */
    getConfig: () => TConfig;
};

/**
 * Stack validation policy using a fixed trusted configuration contract.
 */
export type ConfiguredStackValidationPolicy<TConfig extends object> = Omit<StackValidationPolicy, "validateStack"> & {
    /**
     * Validates the stack using its configured domain values.
     */
    validateStack: (
        args: ConfiguredStackValidationArgs<TConfig>,
        reportViolation: ReportViolation,
    ) => void | Promise<void>;
};

/**
 * Resource validation callback variant supporting both generic SDK arguments and typed test arguments.
 */
type AnyResourceValidation = (
    args: ConfiguredValidationArgs<object> & ResourceValidationArgs,
    reportViolation: ReportViolation,
) => void | Promise<void>;

/**
 * Optional caller-exemption configuration block injected by a trusted Pulumi ESC
 * `policyConfig` environment. Missing, incomplete, non-personal, or unallowlisted
 * configurations fail closed and continue enforcing all policies.
 */
export interface CallerExemptionConfig {
    /**
     * Allowlist of personal Pulumi user logins exempt from sandbox policy enforcement.
     */
    readonly exemptPersonalUsers?: readonly string[];
    /**
     * Pulumi Cloud caller token type supplied from `${context.pulumi.token.type}`.
     */
    readonly tokenType?: string;
    /**
     * Pulumi Cloud caller login supplied from `${context.pulumi.user.login}`.
     */
    readonly userLogin?: string;
}

/**
 * Schema definition for the optional `callerExemption` policy configuration property.
 * Intentionally omitted from `configSchema.required` so packs enforce normally when
 * no exemption configuration is supplied.
 */
export const callerExemptionPropertySchema: PolicyConfigJSONSchema = {
    type: "object",
    description:
        "Optional caller identity metadata supplied by a trusted Pulumi ESC policyConfig environment to exempt allowlisted personal human tokens.",
    additionalProperties: false,
    properties: {
        tokenType: {
            type: "string",
            description: "Pulumi Cloud token type for the current caller (for example 'personal' or 'team').",
        },
        userLogin: {
            type: "string",
            description: "Pulumi Cloud user login for the current caller.",
        },
        exemptPersonalUsers: {
            type: "array",
            items: { type: "string" },
            description: "Explicit allowlist of personal Pulumi user logins exempt from policy enforcement.",
        },
    },
};

/**
 * Evaluates raw policy configuration and returns `true` only when `callerExemption`
 * proves a `personal` Pulumi token whose non-empty `userLogin` is present in
 * `exemptPersonalUsers`. Any missing, malformed, or non-personal input fails closed.
 */
export function isExemptPersonalCaller(config: unknown): boolean {
    if (!isPropertyRecord(config)) {
        return false;
    }

    const exemption = readOptionalProperty(config, "callerExemption");
    if (!isPropertyRecord(exemption)) {
        return false;
    }

    const tokenType = readOptionalProperty(exemption, "tokenType");
    if (tokenType !== "personal") {
        return false;
    }

    const userLogin = readOptionalProperty(exemption, "userLogin");
    if (typeof userLogin !== "string" || userLogin.length === 0) {
        return false;
    }

    const exemptPersonalUsers = readOptionalProperty(exemption, "exemptPersonalUsers");
    if (!Array.isArray(exemptPersonalUsers)) {
        return false;
    }

    return exemptPersonalUsers.some((entry) => typeof entry === "string" && entry.length > 0 && entry === userLogin);
}

/**
 * Reads policy configuration from Pulumi validation arguments and returns whether the
 * caller matches an allowlisted personal exemption.
 */
function isExemptCallerFromArgs(args: {
    /**
     * Reads the current policy's trusted configuration object.
     */
    readonly getConfig: () => object;
}): boolean {
    const config: unknown = args.getConfig();
    return isExemptPersonalCaller(config);
}

/**
 * Clones a policy's `configSchema` and adds optional `callerExemption` metadata while
 * preserving existing `properties` and `required` entries.
 */
function withCallerExemptionSchema(schema?: PolicyConfigSchema): PolicyConfigSchema {
    return {
        properties: {
            ...schema?.properties,
            callerExemption: callerExemptionPropertySchema,
        },
        ...(schema?.required === undefined ? {} : { required: [...schema.required] }),
    };
}

/**
 * Wraps a single resource validation callback so allowlisted personal callers bypass checks.
 */
function wrapResourceValidation(validate: ResourceValidation): ResourceValidation {
    return (args, reportViolation) => {
        if (isExemptCallerFromArgs(args)) {
            return;
        }
        return validate(args, reportViolation);
    };
}

/**
 * Wraps a configured remediation policy while preserving its narrow config contract.
 */
export function withCallerExemption<TConfig extends object>(
    policy: ConfiguredRemediationPolicy<TConfig>,
): ConfiguredRemediationPolicy<TConfig>;
/**
 * Wraps a configured validation policy while preserving its narrow config contract.
 */
export function withCallerExemption<TConfig extends object>(
    policy: ConfiguredValidationPolicy<TConfig>,
): ConfiguredValidationPolicy<TConfig>;
/**
 * Wraps a configured stack validation policy while preserving its narrow config contract.
 */
export function withCallerExemption<TConfig extends object>(
    policy: ConfiguredStackValidationPolicy<TConfig>,
): ConfiguredStackValidationPolicy<TConfig>;
/**
 * Wraps a resource validation policy with fail-closed `callerExemption` handling.
 */
export function withCallerExemption(policy: ResourceValidationPolicy): ResourceValidationPolicy;
/**
 * Wraps a stack validation policy with fail-closed `callerExemption` handling.
 */
export function withCallerExemption(policy: StackValidationPolicy): StackValidationPolicy;
/**
 * Wraps a resource or stack policy with fail-closed `callerExemption` handling.
 */
export function withCallerExemption(
    policy: ResourceValidationPolicy | StackValidationPolicy,
): ResourceValidationPolicy | StackValidationPolicy;
/**
 * Wraps a resource or stack policy so allowlisted personal Pulumi callers skip resource
 * validation, resource remediation, and stack validation while preserving `configSchema`.
 */
export function withCallerExemption(
    policy: ResourceValidationPolicy | StackValidationPolicy,
): ResourceValidationPolicy | StackValidationPolicy {
    const configSchema = withCallerExemptionSchema(policy.configSchema);

    if ("validateStack" in policy) {
        const { validateStack } = policy;
        return {
            ...policy,
            configSchema,
            validateStack: (args, reportViolation) => {
                if (isExemptCallerFromArgs(args)) {
                    return;
                }
                return validateStack(args, reportViolation);
            },
        };
    }

    const { validateResource, remediateResource } = policy;
    const wrappedValidateResource: ResourceValidationPolicy["validateResource"] =
        validateResource === undefined
            ? undefined
            : Array.isArray(validateResource)
              ? validateResource.map((validator: AnyResourceValidation) => wrapResourceValidation(validator))
              : wrapResourceValidation(validateResource);

    const wrappedRemediateResource: ResourceValidationPolicy["remediateResource"] =
        remediateResource === undefined
            ? undefined
            : (args) => {
                  if (isExemptCallerFromArgs(args)) {
                      return undefined;
                  }
                  return remediateResource(args);
              };

    return {
        ...policy,
        configSchema,
        ...(wrappedValidateResource === undefined ? {} : { validateResource: wrappedValidateResource }),
        ...(wrappedRemediateResource === undefined ? {} : { remediateResource: wrappedRemediateResource }),
    };
}
