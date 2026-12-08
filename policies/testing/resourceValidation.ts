import type { PolicyProviderResource, ResourceValidationArgs } from "@pulumi/policy";

import type { ConfiguredValidationArgs } from "../configuredValidation";
import { isPropertyRecord } from "../readProperty";

/**
 * Sentinel value placed in test fixtures to simulate a Pulumi preview output whose
 * value is not yet known. Reading this property through `unknownCheckingProxy`
 * throws `PreviewUnknownError`.
 */
export const unknownPreviewValue: unique symbol = Symbol("unknownPreviewValue");

/**
 * Error thrown when a policy reads a property backed by `unknownPreviewValue` through
 * `unknownCheckingProxy`, mirroring `@pulumi/policy`'s `UnknownValueError`.
 */
export class PreviewUnknownError extends Error {
    /**
     * Property path segments leading to the unknown value.
     */
    readonly path: readonly string[];

    /**
     * Creates a preview unknown-value error for the accessed property path.
     */
    constructor(path: readonly string[]) {
        super(`unknown value at .${path.join(".")} can't be known during preview`);
        this.name = "PreviewUnknownError";
        this.path = path;
    }
}

/**
 * Maps each `unknownCheckingProxy` instance back to its underlying plain record so
 * tests can inspect mutated targets without triggering `get` traps on unknown siblings.
 */
const proxyTargets = new WeakMap<object, Record<string, unknown>>();

/**
 * Wraps a raw property value if it is an unknown sentinel, nested record, or array.
 */
function wrapProxyValue(value: unknown, path: readonly string[]): unknown {
    if (value === unknownPreviewValue) {
        throw new PreviewUnknownError(path);
    }
    if (Array.isArray(value)) {
        return createArrayProxy(value, path);
    }
    if (isPropertyRecord(value)) {
        return createRecordProxy(value, path);
    }
    return value;
}

/**
 * Wraps an array so element reads trigger `PreviewUnknownError` for unknown entries.
 */
function createArrayProxy(target: unknown[], path: readonly string[]): unknown[] {
    return new Proxy(target, {
        /**
         * Intercepts element and common array-iteration reads lazily.
         */
        get: (obj, prop) => {
            if (prop === Symbol.iterator) {
                return function* (): IterableIterator<unknown> {
                    for (let index = 0; index < obj.length; index += 1) {
                        yield wrapProxyValue(obj[index], [...path, String(index)]);
                    }
                };
            }
            if (typeof prop !== "string") {
                return undefined;
            }
            if (prop === "length") {
                return obj.length;
            }
            if (/^(?:0|[1-9][0-9]*)$/u.test(prop)) {
                return wrapProxyValue(obj[Number(prop)], [...path, prop]);
            }
            if (prop === "every") {
                return (predicate: (value: unknown, index: number) => boolean): boolean => {
                    for (let index = 0; index < obj.length; index += 1) {
                        if (!predicate(wrapProxyValue(obj[index], [...path, String(index)]), index)) {
                            return false;
                        }
                    }
                    return true;
                };
            }
            if (prop === "some") {
                return (predicate: (value: unknown, index: number) => boolean): boolean => {
                    for (let index = 0; index < obj.length; index += 1) {
                        if (predicate(wrapProxyValue(obj[index], [...path, String(index)]), index)) {
                            return true;
                        }
                    }
                    return false;
                };
            }
            if (prop === "map") {
                return (mapper: (value: unknown, index: number) => unknown): unknown[] => {
                    const mapped: unknown[] = [];
                    for (let index = 0; index < obj.length; index += 1) {
                        mapped.push(mapper(wrapProxyValue(obj[index], [...path, String(index)]), index));
                    }
                    return mapped;
                };
            }
            if (prop === "flatMap") {
                return (mapper: (value: unknown, index: number) => unknown): unknown[] => {
                    const mapped: unknown[] = [];
                    for (let index = 0; index < obj.length; index += 1) {
                        const result = mapper(wrapProxyValue(obj[index], [...path, String(index)]), index);
                        if (Array.isArray(result)) {
                            for (const item of result) {
                                mapped.push(item);
                            }
                        } else {
                            mapped.push(result);
                        }
                    }
                    return mapped;
                };
            }
            if (prop === "filter") {
                return (predicate: (value: unknown, index: number) => boolean): unknown[] => {
                    const filtered: unknown[] = [];
                    for (let index = 0; index < obj.length; index += 1) {
                        const item = wrapProxyValue(obj[index], [...path, String(index)]);
                        if (predicate(item, index)) {
                            filtered.push(item);
                        }
                    }
                    return filtered;
                };
            }
            if (prop === "push") {
                return (...items: unknown[]): number => obj.push(...items);
            }
            return undefined;
        },
    });
}

/**
 * Wraps a property record in a read-intercepting Proxy whose writes go directly to `target`.
 */
function createRecordProxy(target: Record<string, unknown>, path: readonly string[]): Record<string, unknown> {
    const proxy = new Proxy(target, {
        /**
         * Reads own keys lazily and throws `PreviewUnknownError` when accessing `unknownPreviewValue`.
         */
        get: (obj, prop) => {
            if (typeof prop !== "string") {
                return undefined;
            }
            if (!(prop in obj)) {
                return undefined;
            }
            return wrapProxyValue(obj[prop], [...path, prop]);
        },
    });
    proxyTargets.set(proxy, target);
    return proxy;
}

/**
 * Wraps a resource property record in a lazy proxy matching `@pulumi/policy`'s
 * `unknownCheckingProxy` behavior for `unknownPreviewValue` sentinels.
 */
export function unknownCheckingProxy(target: Record<string, unknown>): Record<string, unknown> {
    return createRecordProxy(target, []);
}

/**
 * Returns the underlying target object for a proxy created by `unknownCheckingProxy`,
 * or returns the original record when it is not proxied.
 */
export function unwrapProxyTarget(record: Record<string, unknown>): Record<string, unknown> {
    return proxyTargets.get(record) ?? record;
}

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
    const base = resourceValidationArgs(options);
    return {
        ...base,
        props: options.props ?? {},
        /**
         * Returns the exact configuration supplied by the test.
         */
        getConfig: () => config,
    };
}
