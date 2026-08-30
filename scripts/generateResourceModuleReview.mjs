import { readFileSync, writeFileSync } from "node:fs";

import { getResourceTypeDecision } from "../bin/policies/resource/resourceTypeDecisions.js";
import { reviewedResourceTypes } from "../bin/policies/resource/reviewedResourceTypes.js";

const commonDevelopmentModules = new Set([
    "acm",
    "alb",
    "amplify",
    "apigateway",
    "apigatewayv2",
    "appconfig",
    "applicationautoscaling",
    "apprunner",
    "appsync",
    "autoscaling",
    "certificatemanager",
    "cloudfront",
    "cloudwatch",
    "cognito",
    "dynamodb",
    "ec2",
    "ecr",
    "ecs",
    "efs",
    "eks",
    "elasticache",
    "elasticloadbalancing",
    "elasticloadbalancingv2",
    "events",
    "iam",
    "kinesis",
    "kinesisfirehose",
    "kms",
    "lambda",
    "lb",
    "logs",
    "opensearch",
    "opensearchserverless",
    "opensearchservice",
    "rds",
    "route53",
    "s3",
    "secretsmanager",
    "sns",
    "sqs",
    "ssm",
    "waf",
    "wafregional",
    "wafv2",
    "xray",
]);

function getModuleName(resourceType) {
    const [packageName, moduleName] = resourceType.split(":");
    return packageName === "aws" ? moduleName.split("/")[0] : moduleName;
}

const resourceTypeReviews = JSON.parse(readFileSync("policies/resource/resourceTypeReviews.json", "utf8"));
const reviewsByResourceType = new Map(resourceTypeReviews.map((review) => [review.resourceType, review]));
const allowedResourcesByModule = new Map();
for (const resourceType of reviewedResourceTypes) {
    if (getResourceTypeDecision(resourceType)?.decision !== "allow") {
        continue;
    }
    const review = reviewsByResourceType.get(resourceType);
    if (!review) {
        throw new Error(`Allowed resource type ${resourceType} does not have a review record.`);
    }
    const moduleName = getModuleName(resourceType);
    const reviews = allowedResourcesByModule.get(moduleName) ?? [];
    reviews.push(review);
    allowedResourcesByModule.set(moduleName, reviews);
}

for (const review of resourceTypeReviews) {
    if (getResourceTypeDecision(review.resourceType)?.decision !== "allow") {
        throw new Error(`Review record ${review.resourceType} is not an allowed resource type.`);
    }
    if (!new Set(["pending", "allow-coarse", "allow-with-controls"]).has(review.status)) {
        throw new Error(`Review record ${review.resourceType} has invalid status ${review.status}.`);
    }
    if (typeof review.reason !== "string" || !Array.isArray(review.requiredPolicies)) {
        throw new Error(`Review record ${review.resourceType} has invalid review metadata.`);
    }
    if (review.status !== "pending" && review.reason.trim() === "") {
        throw new Error(`Completed review record ${review.resourceType} must include a reason.`);
    }
    if (review.status === "allow-coarse" && review.requiredPolicies.length > 0) {
        throw new Error(`Coarse allow review ${review.resourceType} cannot require property policies.`);
    }
    if (review.status === "allow-with-controls" && review.requiredPolicies.length === 0) {
        throw new Error(`Controlled allow review ${review.resourceType} must name its required policies.`);
    }
}

const common = [...allowedResourcesByModule.keys()]
    .filter((moduleName) => commonDevelopmentModules.has(moduleName))
    .sort((left, right) => left.localeCompare(right));
const niche = [...allowedResourcesByModule.keys()]
    .filter((moduleName) => !commonDevelopmentModules.has(moduleName))
    .sort((left, right) => left.localeCompare(right));

function moduleSections(moduleNames) {
    return moduleNames.flatMap((moduleName) => [
        `### ${moduleName}`,
        "",
        ...allowedResourcesByModule
            .get(moduleName)
            .sort((left, right) => left.resourceType.localeCompare(right.resourceType))
            .flatMap((review) => [
                `- ${review.status === "pending" ? "[ ]" : "[x]"} \`${review.resourceType}\``,
                `  - **Status:** ${review.status}`,
                `  - **Reason:** ${review.reason || "Pending resource-level review."}`,
                `  - **Required policies:** ${review.requiredPolicies.length > 0 ? review.requiredPolicies.map((policy) => `\`${policy}\``).join(", ") : "None recorded."}`,
            ]),
        "",
    ]);
}

const lines = [
    "# Allowed resource modules",
    "",
    "This generated review view excludes modules for which every known resource type is denied.",
    "Each module lists only resource types that pass the resource-type gate. Review metadata does not change authorization decisions.",
    "Edit `resourceTypeReviews.json`, then run `npm run generate:resource-modules` to update this file.",
    "",
    "## Common application development services",
    "",
    ...moduleSections(common),
    "## Niche or specialized services",
    "",
    ...moduleSections(niche),
];

writeFileSync("policies/resource/reviewedResourceModules.md", lines.join("\n"));
console.log(`Wrote ${common.length} common and ${niche.length} niche allowed modules.`);
