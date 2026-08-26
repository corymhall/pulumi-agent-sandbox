import type { ResourceValidationArgs, ResourceValidationPolicy } from "@pulumi/policy";

import { isPropertyConfigured, readOptionalProperty } from "../readProperty";

/**
 * Top-level instance-profile properties for EC2 workload resources.
 */
const directProfileProperties: Readonly<Record<string, readonly string[]>> = {
    "aws:ec2/instance:Instance": ["iamInstanceProfile"],
    "aws:ec2/launchConfiguration:LaunchConfiguration": ["iamInstanceProfile"],
    "aws:ec2/launchTemplate:LaunchTemplate": ["iamInstanceProfile"],
    "aws:ec2/spotInstanceRequest:SpotInstanceRequest": ["iamInstanceProfile"],
    "aws-native:autoscaling:LaunchConfiguration": ["iamInstanceProfile"],
    "aws-native:ec2:Instance": ["iamInstanceProfile"],
};

/**
 * Reports each configured instance-profile property without exposing its value.
 */
function denyConfiguredProperties(
    args: ResourceValidationArgs,
    props: Readonly<Record<string, unknown>>,
    propertyNames: readonly string[],
    propertyPrefix: string,
    reportViolation: (message: string) => void,
): void {
    for (const propertyName of propertyNames) {
        if (isPropertyConfigured(props, propertyName)) {
            reportViolation(
                `ESCAPE-006: Resource type '${args.type}' must not configure EC2 instance-profile property '${propertyPrefix}${propertyName}'.`,
            );
        }
    }
}

/**
 * Returns an object property or reports an unsupported configured form.
 */
function readOptionalObject(
    args: ResourceValidationArgs,
    props: Readonly<Record<string, unknown>>,
    propertyName: string,
    reportViolation: (message: string) => void,
): Readonly<Record<string, unknown>> | undefined {
    const value = readOptionalProperty(props, propertyName);
    if (value === undefined) {
        return undefined;
    }
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
        reportViolation(
            `ESCAPE-006: Resource type '${args.type}' has an unsupported EC2 launch configuration in property '${propertyName}'.`,
        );
        return undefined;
    }
    return value as Readonly<Record<string, unknown>>;
}

/**
 * Validates provider-specific nested EC2 instance-profile inputs.
 */
function validateNestedProfiles(args: ResourceValidationArgs, reportViolation: (message: string) => void): void {
    if (args.type === "aws-native:ec2:LaunchTemplate") {
        const launchTemplateData = readOptionalObject(args, args.props, "launchTemplateData", reportViolation);
        if (launchTemplateData) {
            denyConfiguredProperties(
                args,
                launchTemplateData,
                ["iamInstanceProfile"],
                "launchTemplateData.",
                reportViolation,
            );
        }
        return;
    }

    const specificationsProperty =
        args.type === "aws:ec2/spotFleetRequest:SpotFleetRequest"
            ? "launchSpecifications"
            : args.type === "aws-native:ec2:SpotFleet"
              ? "spotFleetRequestConfigData"
              : undefined;
    if (!specificationsProperty) {
        return;
    }

    let specifications: unknown;
    if (args.type === "aws-native:ec2:SpotFleet") {
        const config = readOptionalObject(args, args.props, specificationsProperty, reportViolation);
        if (!config) {
            return;
        }
        specifications = readOptionalProperty(config, "launchSpecifications");
    } else {
        specifications = readOptionalProperty(args.props, specificationsProperty);
    }
    if (specifications === undefined) {
        return;
    }
    if (!Array.isArray(specifications)) {
        reportViolation(`ESCAPE-006: Resource type '${args.type}' has unsupported EC2 launch specifications.`);
        return;
    }
    for (const specification of specifications) {
        if (typeof specification !== "object" || specification === null || Array.isArray(specification)) {
            reportViolation(`ESCAPE-006: Resource type '${args.type}' has an unsupported EC2 launch specification.`);
            continue;
        }
        denyConfiguredProperties(
            args,
            specification as Readonly<Record<string, unknown>>,
            ["iamInstanceProfile", "iamInstanceProfileArn"],
            "launchSpecifications[].",
            reportViolation,
        );
    }
}

/**
 * `ESCAPE-006` denies direct EC2 instance-profile configuration.
 */
export const denyEc2InstanceProfiles: ResourceValidationPolicy = {
    name: "escape-006-deny-ec2-instance-profiles",
    description: "EC2 workloads must not receive IAM instance-profile credentials.",
    enforcementLevel: "mandatory",
    severity: "critical",
    /**
     * Reports direct instance-profile inputs for supported AWS resource forms.
     */
    validateResource: (args, reportViolation) => {
        const propertyNames = directProfileProperties[args.type];
        if (propertyNames) {
            denyConfiguredProperties(args, args.props, propertyNames, "", reportViolation);
        }
        validateNestedProfiles(args, reportViolation);
    },
};
