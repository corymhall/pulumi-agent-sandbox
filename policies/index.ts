import type { Policies } from "@pulumi/policy";

import { denyCredentialProducingResources } from "./cred/denyCredentialProducingResources";
import { denyExplicitKmsKeyPolicies } from "./data/denyExplicitKmsKeyPolicies";
import { denyDynamicProviderResourceTypes } from "./exec/denyDynamicProviderResourceTypes";
import { restrictResourcePackages } from "./exec/restrictResourcePackages";
import { denyAllIamResources } from "./iam/denyAllIamResources";
import { denyOrganizationAndAccountResources } from "./iam/denyOrganizationAndAccountResources";
import { denyUnsupportedResourcePolicies } from "./iam/denyUnsupportedResourcePolicies";
import { requireBoundedIamResources } from "./iam/requireBoundedIamResources";
import { restrictIamRoleTrust } from "./iam/restrictIamRoleTrust";
import { allowEventBridgeLambdaInvocation } from "./integration/allowEventBridgeLambdaInvocation";
import { allowS3LambdaInvocation } from "./integration/allowS3LambdaInvocation";
import { allowSnsSqsDelivery } from "./integration/allowSnsSqsDelivery";
import { denyCustomAwsServiceEndpoints } from "./target/denyCustomAwsServiceEndpoints";
import { requireApprovedAwsRegions } from "./target/requireApprovedAwsRegions";
import { requireEnvironmentAwsCredentials } from "./target/requireEnvironmentAwsCredentials";

/**
 * All resource policies exported by this policy pack in evaluation order.
 */
export const policies: Policies = [
    denyDynamicProviderResourceTypes,
    restrictResourcePackages,
    requireApprovedAwsRegions,
    requireEnvironmentAwsCredentials,
    denyCustomAwsServiceEndpoints,
    denyCredentialProducingResources,
    denyAllIamResources,
    requireBoundedIamResources,
    restrictIamRoleTrust,
    denyExplicitKmsKeyPolicies,
    allowS3LambdaInvocation,
    allowEventBridgeLambdaInvocation,
    allowSnsSqsDelivery,
    denyUnsupportedResourcePolicies,
    denyOrganizationAndAccountResources,
];
