import type { PolicyProviderResource, ResourceValidationArgs } from "@pulumi/policy";

import type { ConfiguredValidationArgs } from "../configuredValidation";

/**
 * Raw resource inputs and optional provider information supplied by a test.
 * Malformed resource properties are permitted so tests exercise policy boundaries.
 */
export interface ValidationFixtureOptions {
    /**
     * Resource token supplied to the policy.
     */
    type: string;
    /**
     * Resource name used in diagnostics.
     */
    name?: string;
    /**
     * Unchecked properties, including getters that can throw preview errors.
     */
    props?: Record<string, unknown>;
    /**
     * Provider association when the tested policy inspects it.
     */
    provider?: PolicyProviderResource;
}

/**
 * Fails if a test starts relying on SDK operations this fixture does not simulate.
 * Returning never satisfies generic SDK methods without fabricating typed data.
 */
function unsupportedOperation(): never {
    throw new Error("The resource validation fixture does not implement this SDK operation.");
}

/**
 * Creates a complete SDK argument object for a policy that does not read config.
 * Property objects are passed through without enumeration to preserve preview errors.
 */
export function resourceValidationArgs(options: ValidationFixtureOptions): ResourceValidationArgs {
    const name = options.name ?? "test";
    return {
        type: options.type,
        name,
        props: options.props ?? {},
        urn: `urn:pulumi:dev::test::${options.type}::${name}`,
        ...(options.provider === undefined ? {} : { provider: options.provider }),
        opts: {
            protect: false,
            ignoreChanges: [],
            aliases: [],
            customTimeouts: { createSeconds: 0, updateSeconds: 0, deleteSeconds: 0 },
            additionalSecretOutputs: [],
        },
        stackTags: new Map<string, string>(),
        isType: unsupportedOperation,
        asType: unsupportedOperation,
        getConfig: unsupportedOperation,
        notApplicable: unsupportedOperation,
    };
}

/**
 * Supplies one known test configuration, preserving its inferred fields. This is
 * a fixture constructor, not a generic decoder of unchecked configuration.
 */
export function configuredValidationArgs<TConfig extends object>(
    options: ValidationFixtureOptions,
    config: TConfig,
): ConfiguredValidationArgs<TConfig> {
    return {
        ...resourceValidationArgs(options),
        /**
         * Returns the exact configuration supplied by the test.
         */
        getConfig: () => config,
    };
}
