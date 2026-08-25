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
