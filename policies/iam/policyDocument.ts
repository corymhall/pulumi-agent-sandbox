import type { PolicyConfigSchema } from "@pulumi/policy";

import type { ConfiguredValidationArgs } from "../configuredValidation";

/**
 * Trusted configuration for IAM role service principals.
 */
export interface ServiceTrustConfig {
    /**
     * Exact AWS service principal names that roles can trust.
     */
    readonly allowedServicePrincipals?: readonly string[];
}

/**
 * Policy configuration schema for approved role service principals.
 */
export const serviceTrustConfigSchemaProperties: Readonly<PolicyConfigSchema["properties"]> = {
    allowedServicePrincipals: { type: "array", items: { type: "string" }, default: [] },
};

/**
 * A normalized IAM principal string or map from principal type to exact values.
 */
export type PolicyPrincipal = string | Readonly<Record<string, readonly string[]>>;

/**
 * A normalized IAM condition map from operator and context key to values.
 */
export type PolicyCondition = Readonly<Record<string, Readonly<Record<string, readonly string[]>>>>;

/**
 * The normalized security fields from one IAM policy statement.
 */
export interface PolicyStatement {
    /**
     * Actions granted or denied by the statement.
     */
    readonly actions?: readonly string[];
    /**
     * Conditions that limit the statement.
     */
    readonly condition?: PolicyCondition;
    /**
     * Statement effect.
     */
    readonly effect?: string;
    /**
     * Whether the source statement contains `NotAction`.
     */
    readonly hasNotAction: boolean;
    /**
     * Whether the source statement contains `NotPrincipal`.
     */
    readonly hasNotPrincipal: boolean;
    /**
     * Whether the source statement contains `NotResource`.
     */
    readonly hasNotResource: boolean;
    /**
     * Principal granted or denied by the statement.
     */
    readonly principal?: PolicyPrincipal;
    /**
     * Resources granted or denied by the statement.
     */
    readonly resources?: readonly string[];
}

/**
 * A normalized IAM policy document.
 */
export interface PolicyDocument {
    /**
     * Statements in their original order.
     */
    readonly statements: readonly PolicyStatement[];
}

/**
 * Reports malformed or unsupported IAM policy document structures.
 */
export class PolicyDocumentError extends Error {}

/**
 * Returns whether a value is a non-null, non-array object.
 */
function isRecord(value: unknown): value is Record<string, unknown> {
    return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Rejects objects that define multiple keys differing only by letter case.
 */
function assertUniqueCaseInsensitiveKeys(record: Readonly<Record<string, unknown>>, context: string): void {
    const seen = new Set<string>();
    for (const key of Object.keys(record)) {
        const lower = key.toLowerCase();
        if (seen.has(lower)) {
            throw new PolicyDocumentError(`${context} contains duplicate case-variant key '${key}'`);
        }
        seen.add(lower);
    }
}

/**
 * Reads an IAM JSON property without requiring a specific key case.
 */
function getCaseInsensitive(record: Readonly<Record<string, unknown>>, propertyName: string): unknown {
    const key = Object.keys(record).find((candidate) => candidate.toLowerCase() === propertyName.toLowerCase());
    return key === undefined ? undefined : record[key];
}

/**
 * Normalizes an IAM condition scalar or array of scalars into strings and rejects unsupported forms.
 */
function normalizeConditionValues(value: unknown, description: string): readonly string[] | undefined {
    if (value === undefined) {
        return undefined;
    }
    if (
        typeof value === "string" ||
        typeof value === "boolean" ||
        (typeof value === "number" && Number.isFinite(value))
    ) {
        return [String(value)];
    }
    if (
        Array.isArray(value) &&
        value.every(
            (item) =>
                typeof item === "string" ||
                typeof item === "boolean" ||
                (typeof item === "number" && Number.isFinite(item)),
        )
    ) {
        return value.map((item) => String(item));
    }
    throw new PolicyDocumentError(`${description} must be a string, boolean, finite number, or array of those values`);
}
/**
 * Normalizes one IAM string or string array and rejects other forms.
 */
function normalizeStringArray(value: unknown, description: string): readonly string[] | undefined {
    if (value === undefined) {
        return undefined;
    }
    if (typeof value === "string") {
        return [value];
    }
    if (Array.isArray(value) && value.every((item) => typeof item === "string")) {
        return value;
    }
    throw new PolicyDocumentError(`${description} must be a string or an array of strings`);
}

/**
 * Normalizes an optional IAM `Principal` value.
 */
function normalizePrincipal(value: unknown): PolicyPrincipal | undefined {
    if (value === undefined || typeof value === "string") {
        return value;
    }
    if (!isRecord(value)) {
        throw new PolicyDocumentError("Principal must be a string or an object");
    }
    assertUniqueCaseInsensitiveKeys(value, "Principal");

    return Object.fromEntries(
        Object.entries(value).map(([principalType, principals]) => [
            principalType.toLowerCase(),
            normalizeStringArray(principals, `Principal '${principalType}'`) ?? [],
        ]),
    );
}

/**
 * Normalizes an optional IAM `Condition` object.
 */
function normalizeCondition(value: unknown): PolicyCondition | undefined {
    if (value === undefined) {
        return undefined;
    }
    if (!isRecord(value)) {
        throw new PolicyDocumentError("Condition must be an object");
    }
    assertUniqueCaseInsensitiveKeys(value, "Condition");

    return Object.fromEntries(
        Object.entries(value).map(([operator, conditionValue]) => {
            if (!isRecord(conditionValue)) {
                throw new PolicyDocumentError(`Condition operator '${operator}' must contain an object`);
            }
            assertUniqueCaseInsensitiveKeys(conditionValue, `Condition operator '${operator}'`);
            return [
                operator.toLowerCase(),
                Object.fromEntries(
                    Object.entries(conditionValue).map(([conditionKey, values]) => [
                        conditionKey.toLowerCase(),
                        normalizeConditionValues(values, `Condition '${conditionKey}'`) ?? [],
                    ]),
                ),
            ];
        }),
    );
}

/**
 * Extracts and normalizes the security fields used by policy evaluators.
 */
function normalizeStatement(value: unknown): PolicyStatement {
    if (!isRecord(value)) {
        throw new PolicyDocumentError("Statement must be an object");
    }
    assertUniqueCaseInsensitiveKeys(value, "Statement");

    const effect = getCaseInsensitive(value, "Effect");
    if (effect !== undefined && typeof effect !== "string") {
        throw new PolicyDocumentError("Statement Effect must be a string");
    }

    return {
        actions: normalizeStringArray(getCaseInsensitive(value, "Action"), "Statement Action"),
        condition: normalizeCondition(getCaseInsensitive(value, "Condition")),
        effect,
        hasNotAction: getCaseInsensitive(value, "NotAction") !== undefined,
        hasNotPrincipal: getCaseInsensitive(value, "NotPrincipal") !== undefined,
        hasNotResource: getCaseInsensitive(value, "NotResource") !== undefined,
        principal: normalizePrincipal(getCaseInsensitive(value, "Principal")),
        resources: normalizeStringArray(getCaseInsensitive(value, "Resource"), "Statement Resource"),
    };
}

/**
 * Parses a JSON string or object into the normalized policy document model.
 * Unknown-value errors from property access propagate to the Policy SDK.
 */
export function normalizePolicyDocument(document: unknown): PolicyDocument {
    let value = document;
    if (typeof value === "string") {
        try {
            value = JSON.parse(value);
        } catch (error) {
            throw new PolicyDocumentError("Policy document could not be read", { cause: error });
        }
    }
    if (!isRecord(value)) {
        throw new PolicyDocumentError("Policy document must be an object");
    }
    assertUniqueCaseInsensitiveKeys(value, "Policy document");

    const statementValue = getCaseInsensitive(value, "Statement");
    if (statementValue === undefined) {
        throw new PolicyDocumentError("Policy document must contain Statement");
    }
    const statements = Array.isArray(statementValue) ? statementValue : [statementValue];
    return { statements: statements.map(normalizeStatement) };
}

/**
 * Returns whether an Allow statement contains a principal or `NotPrincipal` grant.
 */
export function hasAllowPrincipal(document: PolicyDocument): boolean {
    return document.statements.some(
        (statement) =>
            statement.effect?.toLowerCase() === "allow" &&
            (statement.principal !== undefined || statement.hasNotPrincipal),
    );
}

/**
 * Reports malformed role trust and principals other than approved AWS services.
 */
export function validateServiceTrustPolicy(
    args: ConfiguredValidationArgs<ServiceTrustConfig>,
    document: unknown,
    reportViolation: (message: string) => void,
): void {
    let normalized: PolicyDocument;
    try {
        normalized = normalizePolicyDocument(document);
    } catch (error) {
        if (!(error instanceof PolicyDocumentError)) {
            throw error;
        }
        reportViolation(`IAM-012: Resource type '${args.type}' has a malformed or unknown role trust policy.`);
        return;
    }

    const config = args.getConfig();
    for (const statement of normalized.statements) {
        if (statement.effect?.toLowerCase() !== "allow") {
            continue;
        }
        const validActions =
            !statement.hasNotAction &&
            statement.actions?.length !== 0 &&
            statement.actions?.every((action) => action.toLowerCase() === "sts:assumerole");
        if (!validActions) {
            reportViolation(`IAM-012: Resource type '${args.type}' has unsupported actions in its role trust policy.`);
        }
        if (statement.hasNotPrincipal || typeof statement.principal !== "object") {
            reportViolation(
                `IAM-012: Resource type '${args.type}' must trust only approved AWS services in its role trust policy.`,
            );
            continue;
        }

        const entries = Object.entries(statement.principal);
        const [entry] = entries;
        if (
            entries.length !== 1 ||
            entry === undefined ||
            entry[0] !== "service" ||
            entry[1].length === 0 ||
            !entry[1].every((principal) => config.allowedServicePrincipals?.includes(principal))
        ) {
            reportViolation(
                `IAM-012: Resource type '${args.type}' must trust only approved AWS services in its role trust policy.`,
            );
        }
    }
}
