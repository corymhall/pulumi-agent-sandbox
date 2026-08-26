import type { Policies } from "@pulumi/policy";

import { denyCredentialProducingResources } from "./cred/denyCredentialProducingResources";
import { denyExplicitKmsKeyPolicies } from "./data/denyExplicitKmsKeyPolicies";
import { denyEc2InstanceProfiles } from "./escape/denyEc2InstanceProfiles";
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
    denyEc2InstanceProfiles,
    requireSameStackWorkloadRoles,
    requireBoundedIamResources,
    restrictIamRoleTrust,
    denyExplicitKmsKeyPolicies,
    allowS3LambdaInvocation,
    allowEventBridgeLambdaInvocation,
    allowSnsSqsDelivery,
    denyUnsupportedResourcePolicies,
];
