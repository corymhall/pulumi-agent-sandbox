import type { ReportViolation, ResourceValidationArgs, ResourceValidationPolicy } from "@pulumi/policy";

/**
 * SDK arguments with the one configuration contract used by a policy. The SDK's
 * generic getConfig method satisfies this narrower requirement. Configuration is
 * trusted and schema-checked by the runner; this type does not decode raw input.
 */
export type ConfiguredValidationArgs<TConfig extends object> = Omit<ResourceValidationArgs, "getConfig" | "props"> & {
    /**
     * Raw resource inputs typed as `unknown` values rather than `any`.
     */
    props: Record<string, unknown>;
    /**
     * Returns this policy's trusted configuration, not a caller-selected type.
     */
    getConfig: () => TConfig;
};

/**
 * One resource validator with a fixed configuration contract. It remains usable
 * by the Policy SDK, whose argument object supplies all required operations.
 */
export type ConfiguredValidationPolicy<TConfig extends object> = Omit<ResourceValidationPolicy, "validateResource"> & {
    /**
     * Validates raw resource inputs using the policy's configured domain values.
     */
    validateResource: (
        args: ConfiguredValidationArgs<TConfig>,
        reportViolation: ReportViolation,
    ) => void | Promise<void>;
};

/**
 * A configured validator with remediation that returns raw provider properties
 * or undefined when no change is needed. It does not claim a provider schema.
 */
export type ConfiguredRemediationPolicy<TConfig extends object> = Omit<
    ConfiguredValidationPolicy<TConfig>,
    "remediateResource"
> & {
    /**
     * Returns replacement inputs without discarding unrelated resource properties.
     */
    remediateResource: (args: ConfiguredValidationArgs<TConfig>) => Record<string, unknown> | undefined;
};
