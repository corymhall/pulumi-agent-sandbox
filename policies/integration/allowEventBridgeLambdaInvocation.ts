import { isSandboxEventRuleArn } from "./config";
import { createLambdaInvocationPolicy } from "./lambdaPermission";

/**
 * `INTEGRATION-002` permits only same-account sandbox EventBridge rules to invoke Lambda.
 */
export const allowEventBridgeLambdaInvocation = createLambdaInvocationPolicy({
    name: "integration-002-allow-eventbridge-lambda-invocation",
    description: "EventBridge Lambda permissions must use a sandbox rule and function.",
    principal: "events.amazonaws.com",
    ruleId: "INTEGRATION-002",
    validateSourceArn: isSandboxEventRuleArn,
});
