#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Run once in the fresh namespace created for this example.
set -euo pipefail
dir=${1:?Usage: bash verify.sh RENDERED_DIRECTORY}
k() { kubectl -n openshell-reports "$@"; }
snapshot=$(jq -er '.metadata.name' "$dir/policy.json")
claim=sandboxclaim.agents.kruise.io/weekly
k wait --for=jsonpath='{.status.claimedReplicas}'=1 "$claim" --timeout=5m
[[ $(k get "$claim" -o jsonpath='{.spec.templateName}') == "$snapshot" ]] ||
  { echo "Claim does not reference the rendered SandboxSet" >&2; exit 1; }
k get configmap "$snapshot" -o json |
  jq -e --rawfile policy "$dir/weekly.yaml" --rawfile rules "$dir/sandbox-policy.rego" '
    .immutable and .data["data.yaml"] == $policy and .data["sandbox-policy.rego"] == $rules
    or error("ConfigMap differs from the checked snapshot")' >/dev/null

# Follow the controller's Pod binding rather than assuming a Pod name.
uid=$(k get sandboxes.agents.kruise.io -l reports.example.com/task=weekly -o json |
  jq -er 'if (.items | length) == 1 then .items[0].status.podInfo.podUID
          else error("expected one claimed sandbox") end')
pod=$(k get pods -l app.kubernetes.io/name=weekly-reporter -o json |
  jq -er --arg uid "$uid" --arg cm "$snapshot" '
    .items[] | select(.metadata.uid == $uid) |
    select(any(.spec.volumes[]; .name == "policy" and .configMap.name == $cm)) |
    select(any(.spec.initContainers[]; .name == "openshell-proxy" and
      any(.volumeMounts[]; .name == "policy" and .mountPath == "/policy" and .readOnly))) |
    .metadata.name') || { echo "No matching Pod with the checked mount" >&2; exit 1; }
k wait --for=condition=Ready "pod/$pod" --timeout=2m

request() {
  local method=$1 report=$2 expected=$3 response body code
  response=$(k exec "$pod" -c reporter -- curl -qsS --max-time 10 \
    --retry 3 --retry-connrefused --noproxy '' --proxy http://127.0.0.1:3128 \
    -X "$method" "http://reports.openshell-reports.svc.cluster.local:8080/reports/$report" \
    -w $'\n%{http_code}')
  code=${response##*$'\n'}
  body=${response%$'\n'*}
  printf '%s /reports/%s -> %s\n' "$method" "$report" "$code"
  [[ $code == "$expected" ]]
  if [[ $expected == 403 ]]; then
    jq -e '.error == "policy_denied"' <<< "$body" >/dev/null
  else
    [[ $body == $'weekly\n' ]]
  fi
}

request GET weekly 200
request GET monthly 403
request POST weekly 403
paths=$(k logs reports -c origin | sed -n 's/.*: url://p')
[[ $paths == /reports/weekly ]] || { echo "Unexpected origin log: $paths" >&2; exit 1; }
echo "Only the weekly GET reached the origin."
