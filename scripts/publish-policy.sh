#!/usr/bin/env bash
set -euo pipefail

# Build, test, publish, and enable the self-contained pulumi-agent-sandbox policy pack.
#
# Usage:
#   ./scripts/publish-policy.sh [org]
#
# Environment variables:
#   PULUMI_AGENT_ORG          Target Pulumi organization (used when [org] argument is omitted)
#   PULUMI_POLICY_PACK_NAME   Policy pack name (default: pulumi-agent-sandbox)
#   PULUMI_POLICY_CONFIG_ENV  ESC environment to attach (default: policy/agent-sandbox-config)
#   PULUMI_POLICY_GROUP       Optional policy group name (default: org default-policy-group)

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
org="${1:-${PULUMI_AGENT_ORG:-}}"
pack_name="${PULUMI_POLICY_PACK_NAME:-pulumi-agent-sandbox}"
config_env="${PULUMI_POLICY_CONFIG_ENV:-policy/agent-sandbox-config}"
policy_group="${PULUMI_POLICY_GROUP:-}"

if [[ -z "$org" ]]; then
  echo "Usage: $0 [org] (or set PULUMI_AGENT_ORG)" >&2
  exit 1
fi

local_version="$(node -e '
const fs = require("node:fs");
const pkg = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
if (typeof pkg.version !== "string" || !pkg.version.trim()) {
  console.error("Missing version in " + process.argv[1]);
  process.exit(1);
}
console.log(pkg.version.trim());
' "${repo_root}/policy/package.json")"

echo "Checking published versions of ${org}/${pack_name} (local: ${local_version})..."
published_json="$(pulumi policy ls "$org" --output json)"

node -e '
const packName = process.argv[1];
const localVersion = process.argv[2];
const packs = JSON.parse(process.argv[3]);

const parseSemver = (v) => {
  const m = /^(\d+)\.(\d+)\.(\d+)(?:-(.+))?$/.exec(v);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]), pre: m[4] ?? "" };
};

const cmpSemver = (a, b) => {
  if (a.major !== b.major) return a.major - b.major;
  if (a.minor !== b.minor) return a.minor - b.minor;
  if (a.patch !== b.patch) return a.patch - b.patch;
  if (a.pre === b.pre) return 0;
  if (a.pre === "") return 1;
  if (b.pre === "") return -1;
  return a.pre.localeCompare(b.pre);
};

const pack = Array.isArray(packs) ? packs.find((p) => p && p.name === packName) : undefined;
const versions = Array.isArray(pack?.versions) ? pack.versions.filter((v) => typeof v === "string") : [];

if (versions.includes(localVersion)) {
  console.error(`Version ${localVersion} of ${packName} is already published. You must bump the version in policy/package.json.`);
  process.exit(1);
}

const localSemver = parseSemver(localVersion);
if (localSemver && versions.length > 0) {
  let highest = null;
  let highestStr = "";
  for (const v of versions) {
    const parsed = parseSemver(v);
    if (parsed && (!highest || cmpSemver(parsed, highest) > 0)) {
      highest = parsed;
      highestStr = v;
    }
  }
  if (highest && cmpSemver(localSemver, highest) <= 0) {
    console.error(`Version ${localVersion} of ${packName} is not greater than latest published version ${highestStr}. You must bump the version in policy/package.json.`);
    process.exit(1);
  }
}
' "$pack_name" "$local_version" "$published_json"

echo "Running policy tests and building self-contained pack..."
npm --prefix "${repo_root}/policy" test

echo "Publishing ${org}/${pack_name}@${local_version}..."
(cd "${repo_root}/policy/dist" && pulumi policy publish "$org")

tmp_config="$(mktemp)"
trap 'rm -f "$tmp_config"' EXIT

node -e '
const fs = require("node:fs");
fs.writeFileSync(process.argv[1], JSON.stringify({ environments: [process.argv[2]] }) + "\n");
' "$tmp_config" "$config_env"

enable_args=("${org}/${pack_name}" "$local_version" --config "$tmp_config")
if [[ -n "$policy_group" ]]; then
  enable_args+=(--policy-group "$policy_group")
fi

echo "Enabling ${org}/${pack_name}@${local_version} with ESC environment ${config_env}..."
pulumi policy enable "${enable_args[@]}"
