import type { ResourceValidationPolicy } from "@pulumi/policy";

import type { ConfiguredValidationPolicy } from "../configuredValidation";
import { readOptionalProperty } from "../readProperty";
import {
    getIntegrationConfig,
    integrationConfigSchema,
    isSandboxLambdaFunction,
    type IntegrationConfig,
} from "./config";

/**
 * Lambda permission resource adapters for both supported AWS providers.
 */
const functionPropertyByResourceType: Readonly<Record<string, string>> = {
    "aws:lambda/permission:Permission": "function",
    "aws-native:lambda:Permission": "functionName",
};

/**
 * Fixed values that define one supported Lambda invocation integration.
 */
export interface LambdaInvocationPolicySpec {
    /**
     * Description for the Pulumi policy.
     */
    readonly description: string;
    /**
     * Stable Pulumi policy name.
     */
    readonly name: string;
    /**
     * Exact AWS service principal that invokes Lambda.
     */
    readonly principal: string;
    /**
     * Actionable guidance displayed when this policy reports a violation.
     */
    readonly remediationSteps: string;
    /**
     * Stable rule identifier used in violations.
     */
    readonly ruleId: string;
    /**
     * Validates the source ARN for this service integration.
     */
    readonly validateSourceArn: (value: unknown, config: IntegrationConfig) => boolean;
}

/**
 * Creates a policy for one exact AWS service-to-Lambda permission form.
 */
export function createLambdaInvocationPolicy(
    spec: LambdaInvocationPolicySpec,
): ConfiguredValidationPolicy<IntegrationConfig> {
    return {
        name: spec.name,
        description: spec.description,
        enforcementLevel: "mandatory",
        severity: "critical",
        remediationSteps: spec.remediationSteps,
        configSchema: integrationConfigSchema,
        /**
         * Validates one Lambda permission when its principal selects this integration.
         */
        validateResource: (args, reportViolation) => {
            const functionProperty = functionPropertyByResourceType[args.type];
            if (!functionProperty) {
                return;
            }
            const principal = readOptionalProperty(args.props, "principal");
            if (principal !== spec.principal) {
                return;
            }

            const config = getIntegrationConfig(args);
            const action = readOptionalProperty(args.props, "action");
            const functionName = readOptionalProperty(args.props, functionProperty);
            const sourceAccount = readOptionalProperty(args.props, "sourceAccount");
            const sourceArn = readOptionalProperty(args.props, "sourceArn");
            const hasUnsupportedForm =
                readOptionalProperty(args.props, "eventSourceToken") !== undefined ||
                readOptionalProperty(args.props, "functionUrlAuthType") !== undefined ||
                readOptionalProperty(args.props, "invokedViaFunctionUrl") !== undefined ||
                readOptionalProperty(args.props, "principalOrgId") !== undefined;

            if (
                action !== "lambda:InvokeFunction" ||
                !isSandboxLambdaFunction(functionName, config) ||
                sourceAccount !== config.sandboxAccountId ||
                !spec.validateSourceArn(sourceArn, config) ||
                hasUnsupportedForm
            ) {
                reportViolation(
                    `${spec.ruleId}: Resource type '${args.type}' must grant only bounded ${spec.principal} Lambda invocation.`,
                );
            }
        },
    } satisfies ConfiguredValidationPolicy<IntegrationConfig> satisfies ResourceValidationPolicy;
}

/**
 * Returns whether a resource type is a supported Lambda permission form.
 */
export function isLambdaPermissionResourceType(resourceType: string): boolean {
    return functionPropertyByResourceType[resourceType] !== undefined;
}
