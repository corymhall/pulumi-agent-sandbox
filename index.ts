import { PolicyPack } from "@pulumi/policy";

import { policies } from "./policies";

new PolicyPack("pulumi-agent-sandbox", {
    description: "Restricts AWS infrastructure that an untrusted Pulumi agent can provision.",
    enforcementLevel: "mandatory",
    policies,
    provider: "aws",
});
