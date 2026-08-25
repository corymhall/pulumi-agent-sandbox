import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";

const schemaPaths = process.argv.slice(2);
if (schemaPaths.length === 0) {
    throw new Error(
        "Usage: node scripts/generateResourceTypeInventory.mjs <aws-schema.json> <aws-native-schema.json> <awsx-schema.json>",
    );
}

const resourceTypes = new Set();
for (const schemaPath of schemaPaths) {
    const schema = JSON.parse(readFileSync(resolve(schemaPath), "utf8"));
    if (!schema.resources || typeof schema.resources !== "object") {
        throw new TypeError(`Schema '${schemaPath}' has no resource inventory.`);
    }
    for (const resourceType of Object.keys(schema.resources)) {
        resourceTypes.add(resourceType);
    }
}

const lines = [
    "/**",
    " * Exact resource tokens reviewed from the AWS, AWS Native, and AWSX provider schemas.",
    " *",
    " * Unknown tokens fail closed until this inventory and the resource-type decisions are reviewed.",
    " */",
    "export const reviewedResourceTypes = [",
    ...[...resourceTypes]
        .sort((left, right) => left.localeCompare(right))
        .map((resourceType) => `    ${JSON.stringify(resourceType)},`),
    "] as const;",
    "",
    "/**",
    " * Set form of the reviewed resource-type inventory.",
    " */",
    "export const reviewedResourceTypeSet: ReadonlySet<string> = new Set(reviewedResourceTypes);",
    "",
];

writeFileSync("policies/resource/reviewedResourceTypes.ts", lines.join("\n"));
