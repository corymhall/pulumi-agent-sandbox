#!/usr/bin/env bash
set -euo pipefail

# Pulumi CLI credential helper (PULUMI_CREDENTIAL_HELPER) that exchanges a credsd-sealed
# AWS Roles Anywhere session for a short-lived Pulumi team token strictly in memory.
# Never writes tokens to ~/.pulumi/credentials.json.
#
# Pass --raw to print only the raw access token (for `sbx secret set-custom --command`).

raw_mode=false
if [[ "${1:-}" == "--raw" ]]; then
  raw_mode=true
fi

reason="initial"
selected_backend=""
if [[ "$raw_mode" == false ]]; then
  req=$(cat)
  reason=$(printf '%s' "$req" | jq -r '.reason // "initial"')
  selected_backend=$(printf '%s' "$req" | jq -r '.selectedBackendUrl // ""')
fi

org="${PULUMI_AGENT_ORG:-}"
if [[ -z "$org" ]]; then
  echo "pulumi-agent-credential-helper: PULUMI_AGENT_ORG must be set" >&2
  exit 1
fi
team="${PULUMI_AGENT_TEAM:-local-agents}"
aws_profile="${PULUMI_AGENT_AWS_PROFILE:-agent-pulumi-bootstrap}"
aws_region="${PULUMI_AGENT_AWS_REGION:-us-east-2}"
backend_url="${PULUMI_AGENT_BACKEND_URL:-https://api.pulumi.com}"
backend_norm="${backend_url%/}"

if [[ "$raw_mode" == false && "$reason" == "initial" && -n "$selected_backend" && "${selected_backend%/}" != "$backend_norm" ]]; then
  printf '{}\n'
  exit 0
fi

jwt=$(aws sts get-web-identity-token \
  --profile "$aws_profile" \
  --region "$aws_region" \
  --endpoint-url "https://sts.${aws_region}.amazonaws.com" \
  --audience "urn:pulumi:org:${org}" \
  --signing-algorithm RS256 \
  --duration-seconds 60 \
  --query WebIdentityToken \
  --output text)

token=$(curl -fsS -X POST "${backend_norm}/api/oauth/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "audience=urn:pulumi:org:${org}" \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:token-exchange" \
  --data-urlencode "subject_token_type=urn:ietf:params:oauth:token-type:id_token" \
  --data-urlencode "requested_token_type=urn:pulumi:token-type:access_token:team" \
  --data-urlencode "scope=team:${team}" \
  --data-urlencode "expiration=900" \
  --data-urlencode "subject_token=${jwt}" \
  | jq -r '.access_token // empty')

if [[ -z "$token" ]]; then
  echo "pulumi-agent-credential-helper: OAuth token exchange did not return an access_token" >&2
  exit 1
fi

if [[ "$raw_mode" == true ]]; then
  printf '%s\n' "$token"
  exit 0
fi

if [[ "$reason" == "initial" && -z "$selected_backend" ]]; then
  jq -cn \
    --arg backend "$backend_norm" \
    --arg token "$token" \
    '{version: 1, backendUrl: $backend, accessToken: $token, expiresAt: (now + 840 | floor | todateiso8601)}'
else
  jq -cn \
    --arg token "$token" \
    '{version: 1, accessToken: $token, expiresAt: (now + 840 | floor | todateiso8601)}'
fi
