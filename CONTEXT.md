# Domain glossary

## Provider inventory

The complete set of managed resource type tokens found in the checked-in Pulumi provider schemas. It includes allowed and denied resource types so that a provider upgrade cannot silently add an unknown type.

## Resource module

A provider namespace that groups related managed resource types, usually by AWS service. Equivalent module names from AWS, AWS Native, and AWSX are shown once in module review views.

## Common application development service

A service commonly used as a building block for application compute, storage, networking, identity, messaging, observability, or data access. This category helps human review and does not grant access.

## Niche or specialized service

A service for a specialized industry, operational, organizational, hardware, migration, media, analytics, or other uncommon use case. This category helps human review and does not deny access.

## Resource decision

The source-controlled allow or deny result for one provider resource type. A module category is not a resource decision.

## Deferred service

An AWS service that is temporarily denied because safe use requires service-specific controls that are not implemented. A deferred service can be reviewed and enabled when a provider reproduction needs it.

## Trusted existing hosted zone

An existing Route 53 hosted zone whose ID is supplied by trusted policy configuration. The agent can create records in it but cannot select another existing zone.

## Sandbox hosted zone

A public or private Route 53 hosted zone created by the agent in the current stack. A public sandbox hosted zone does not control its domain unless an external registrar or parent zone delegates authority to it.
