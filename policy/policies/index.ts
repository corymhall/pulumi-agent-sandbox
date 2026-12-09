import type { Policies } from "@pulumi/policy";

import { withCallerExemption } from "./callerExemption";
import { denyCredentialProducingResources } from "./cred/denyCredentialProducingResources";
import { requireSameStackWorkloadRoles } from "./escape/requireSameStackWorkloadRoles";
import { restrictResourcePackages } from "./exec/restrictResourcePackages";
import { denyUnsupportedResourcePolicies } from "./iam/denyUnsupportedResourcePolicies";
import { requireBoundedIamResources } from "./iam/requireBoundedIamResources";
import { restrictIamRoleTrust } from "./iam/restrictIamRoleTrust";
import { allowEventBridgeLambdaInvocation } from "./integration/allowEventBridgeLambdaInvocation";
import { allowS3LambdaInvocation } from "./integration/allowS3LambdaInvocation";
import { allowSnsSqsDelivery } from "./integration/allowSnsSqsDelivery";
import { restrictResourceTypes } from "./resource/restrictResourceTypes";
import { denyCustomAwsServiceEndpoints } from "./target/denyCustomAwsServiceEndpoints";
import { requireApprovedAwsRegions } from "./target/requireApprovedAwsRegions";
import { requireEnvironmentAwsCredentials } from "./target/requireEnvironmentAwsCredentials";

/**
 * All resource policies exported by this policy pack in evaluation order.
 */
export const policies: Policies = [
    restrictResourcePackages,
    restrictResourceTypes,
    requireApprovedAwsRegions,
    requireEnvironmentAwsCredentials,
    denyCustomAwsServiceEndpoints,
    denyCredentialProducingResources,
    requireSameStackWorkloadRoles,
    requireBoundedIamResources,
    restrictIamRoleTrust,
    allowS3LambdaInvocation,
    allowEventBridgeLambdaInvocation,
    allowSnsSqsDelivery,
    denyUnsupportedResourcePolicies,
].map(withCallerExemption);
