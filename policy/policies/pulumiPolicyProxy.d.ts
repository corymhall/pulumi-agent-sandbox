/**
 * Type declarations for `@pulumi/policy@1.21.0`'s runtime `proxy` exports.
 * Upstream `index.d.ts` re-exports `UnknownValueError` and `unknownCheckingProxy` from
 * `./proxy`, while `proxy.d.ts` was stripped by `stripInternal: true` during publishing.
 */
declare module "@pulumi/policy/proxy" {
    /**
     * Error thrown by `@pulumi/policy`'s preview proxy when reading an unknown property.
     */
    export class UnknownValueError extends Error {
        /**
         * Internal Pulumi unknown-value type sentinel that triggered this error.
         */
        readonly unknownTypeSentinel: unknown;
        /**
         * Property path segments leading to the unknown value.
         */
        readonly props: readonly (string | symbol)[];

        /**
         * Creates a preview unknown-value error for the accessed property path.
         */
        constructor(unknownTypeSentinel: unknown, props: readonly (string | symbol)[]);
    }

    /**
     * Wraps a resource property record so reads on Pulumi unknown-value sentinels throw `UnknownValueError`.
     */
    export function unknownCheckingProxy<T extends Record<string, unknown>>(toProxy: T): T;
}

export {};
