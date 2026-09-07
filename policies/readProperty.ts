/**
 * Recognizes a non-null, non-array object for dynamic property reads. No field
 * existence or field type is claimed; all property values remain unchecked.
 * Does not enumerate or read properties, so unknown preview values stay lazy.
 */
export function isPropertyRecord(value: unknown): value is Readonly<Record<string, unknown>> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Reads an optional resource property and lets unknown Pulumi values propagate to the Policy SDK.
 */
export function readOptionalProperty(props: Readonly<Record<string, unknown>>, propertyName: string): unknown {
    if (!(propertyName in props)) {
        return undefined;
    }
    return props[propertyName];
}

/**
 * Returns whether a resource property is present with a value other than `undefined`.
 */
export function isPropertyConfigured(props: Readonly<Record<string, unknown>>, propertyName: string): boolean {
    return readOptionalProperty(props, propertyName) !== undefined;
}
