/**
 * IAM resource types supported by the bounded IAM property policies and the resource-type gate.
 */
export const boundedIamResourceTypes = [
    "aws:iam/instanceProfile:InstanceProfile",
    "aws:iam/policy:Policy",
    "aws:iam/role:Role",
    "aws:iam/rolePoliciesExclusive:RolePoliciesExclusive",
    "aws:iam/rolePolicy:RolePolicy",
    "aws:iam/rolePolicyAttachment:RolePolicyAttachment",
    "aws:iam/rolePolicyAttachmentsExclusive:RolePolicyAttachmentsExclusive",
    "aws-native:iam:InstanceProfile",
    "aws-native:iam:ManagedPolicy",
    "aws-native:iam:Role",
    "aws-native:iam:RolePolicy",
] as const;

/**
 * Returns whether a resource token belongs to an IAM module in either AWS provider.
 */
export function isIamResourceType(resourceType: string): boolean {
    return resourceType.startsWith("aws:iam/") || resourceType.startsWith("aws-native:iam:");
}
