/**
 * AWS service module names temporarily denied until service-specific controls are implemented.
 *
 * Moving a service out of this list requires the relevant credential, IAM, protected-network,
 * and cost controls with tests.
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
