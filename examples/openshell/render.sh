#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

# Render only the reviewed example. No cluster or gateway is required.
set -euo pipefail
if [[ $# != 2 ]]; then
  echo "Usage: bash render.sh OPENSHELL_CHECKOUT NEW_DIRECTORY" >&2
  exit 2
fi

src=$(dirname "$0")
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
cp "$src/weekly.yaml" "$src/reports.yaml" "$stage/"
cp "$1/crates/openshell-supervisor-network/data/sandbox-policy.rego" "$stage/"
(
  cd "$stage"
  echo '5b56c2c5108e6bf7d96f9e91ef2973a17e35c440643f074946e560647d4124ef  sandbox-policy.rego' |
    shasum -a 256 -c -
  if ! openshell-prover check weekly.yaml --boundary reports.yaml --output json > proof.json ||
    ! jq -es '
      length == 1 and (.[0] |
        .schema_version == 1 and .check == "boundary" and
        .exit_code == 0 and .result == "within_boundary" and
        (.coverage.domains | type == "array" and
          index("network_l4") != null and index("network_rest") != null))' proof.json >/dev/null
  then
    echo "OpenShell could not confirm the required network boundary" >&2
    cat proof.json >&2
    exit 1
  fi
)

# Use the same staged bytes for the check and the read-only mount.
KUBECONFIG=/dev/null kubectl create configmap weekly --dry-run=client --append-hash -o json \
  --from-file=data.yaml="$stage/weekly.yaml" \
  --from-file="$stage/sandbox-policy.rego" |
  jq '.immutable = true' > "$stage/policy.json"
snapshot=$(jq -er '.metadata.name' "$stage/policy.json")
sed "s/WEEKLY_SNAPSHOT/$snapshot/g" "$src/sandbox.yaml.tmpl" > "$stage/sandbox.yaml"

mkdir -- "$2"
cp "$stage"/* "$2/"
