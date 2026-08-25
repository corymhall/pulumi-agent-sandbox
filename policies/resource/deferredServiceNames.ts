/**
 * AWS service module names temporarily denied until service-specific controls are implemented.
 *
 * Moving a service out of this list requires the relevant public-access, cross-account, IAM,
 * data-source, network, and cost rules with tests.
 */
export const deferredServiceNames = [
    "codeartifact",
    "eventschemas",
    "glue",
    "grafana",
    "lakeformation",
    "msk",
    "pipes",
    "s3objectlambda",
    "schemas",
    "vpclattice",
] as const;

/**
 * Set form of the temporarily deferred service inventory.
 */
export const deferredServiceNameSet: ReadonlySet<string> = new Set(deferredServiceNames);
