import { isSandboxEventRuleArn } from "./config";
import { createLambdaInvocationPolicy } from "./lambdaPermission";

/**
 * `INTEGRATION-002` permits only same-account sandbox EventBridge rules to invoke Lambda.
 */
export const allowEventBridgeLambdaInvocation = createLambdaInvocationPolicy({
    name: "integration-002-allow-eventbridge-lambda-invocation",
    description: "EventBridge Lambda permissions must use a sandbox rule and function.",
    principal: "events.amazonaws.com",
    remediationSteps:
        'Configure the Lambda permission with `action: "lambda:InvokeFunction"`, `principal: "events.amazonaws.com"`, `sourceAccount` equal to `sandboxAccountId`, and `sourceArn` and the target Lambda function scoped to `sandboxNamePrefix` without wildcards.',
    ruleId: "INTEGRATION-002",
    validateSourceArn: isSandboxEventRuleArn,
});
