import { writeFileSync } from "node:fs";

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

const allowedModules = new Set();
for (const resourceType of reviewedResourceTypes) {
    if (getResourceTypeDecision(resourceType)?.decision === "allow") {
        allowedModules.add(getModuleName(resourceType));
    }
}

const common = [...allowedModules]
    .filter((moduleName) => commonDevelopmentModules.has(moduleName))
    .sort((left, right) => left.localeCompare(right));
const niche = [...allowedModules]
    .filter((moduleName) => !commonDevelopmentModules.has(moduleName))
    .sort((left, right) => left.localeCompare(right));

const lines = [
    "# Allowed resource modules",
    "",
    "This review view excludes modules for which every known resource type is denied.",
    "A module can still contain property-level restrictions or individually denied resource types.",
    "",
    "## Common application development services",
    "",
    ...common,
    "",
    "## Niche or specialized services",
    "",
    ...niche,
    "",
];

writeFileSync("policies/resource/reviewedResourceModules.txt", lines.join("\n"));
console.log(`Wrote ${common.length} common and ${niche.length} niche allowed modules.`);
