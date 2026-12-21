# Allocate a sandbox with a checked OpenShell policy

A reporting team can read weekly and monthly reports on one host. A weekly
digest job only needs `GET /reports/weekly`. This example checks the job's
policy before allocation and tests which requests reach a reports service
from the sandbox that OpenKruise Agents delivers.

| Step | Component | What to check |
| --- | --- | --- |
| Before allocation | OpenShell Prover | The task fits the operator's boundary |
| Allocation | SandboxSet and SandboxClaim | The claimed Pod mounts the checked files |
| During the task | OpenShell network proxy | Only the weekly GET reaches the origin |

The standalone proxy sees requests sent to it. It has no trusted executable
identity, so the two fixtures use `/**` for all clients. A client can connect
directly. Keep your existing isolation and egress controls for untrusted
code. This HTTP example does not require an OpenShell gateway or changes to
the OpenKruise Agents controllers.

## Check the policies offline

Run the commands in `examples/openshell` with Bash, `jq`, `shasum` and
`kubectl`. Use the [OpenShell CLI build instructions](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-prover-cli/README.md)
to build `openshell-prover` from the same checkout as the Rego rules.
The example pins the rules by SHA-256 and the images by digest.

```bash
export OPENSHELL_ROOT=/path/to/openshell
git -C "$OPENSHELL_ROOT" rev-parse HEAD
# Expected revision: cc422a58be8d32c3909c9ac1679cb73506bd102e
export PATH="$OPENSHELL_ROOT/target/debug:$PATH"
work=$(mktemp -d)
bash render.sh "$OPENSHELL_ROOT" "$work/weekly"
jq '{result, coverage}' "$work/weekly/proof.json"
```

[render.sh](render.sh) checks [weekly.yaml](weekly.yaml) against the team
boundary in [reports.yaml](reports.yaml). Expect `within_boundary` with
`network_l4` and `network_rest` coverage. The script uses the same staged
bytes to build an immutable ConfigMap. Its name also identifies the
SandboxSet referenced by the claim in [the template](sandbox.yaml.tmpl).
A failed check produces no manifests. Use only these reviewed fixtures in
a trusted working directory.

Reverse the inputs to request **both** reports under a weekly-only boundary.
Expect exit code 1, `exceeds_boundary` and a `GET /reports/monthly`
counterexample. No cluster access is needed for either check.

```bash
openshell-prover check reports.yaml --boundary weekly.yaml --output json
```

## Allocate and test the sandbox

Use a disposable Kubernetes 1.33+ test cluster with a Linux amd64 node,
the `cluster.local` DNS suffix, and the OpenKruise Agents SandboxSet,
SandboxClaim and Sandbox controllers. Allow the test Pod to resolve cluster
DNS and reach the reports Service on port 8080. You need permission to
create the resources, read Pod logs and run `kubectl exec`.

Check the current context. Use a **new** namespace named `openshell-reports`,
as both policies include the Service's full DNS name. Stop if the namespace
exists. Limit write access to the operator for the duration of the test.

```bash
kubectl config current-context
(
  set -e
  kubectl create namespace openshell-reports
  kubectl -n openshell-reports create -f origin.yaml
  kubectl -n openshell-reports wait --for=condition=Ready pod/reports --timeout=2m
  kubectl -n openshell-reports create -f "$work/weekly/policy.json"
  kubectl -n openshell-reports create -f "$work/weekly/sandbox.yaml"
  bash verify.sh "$work/weekly"
)
```

The set keeps zero warm replicas. The claim requests one sandbox on demand.
[verify.sh](verify.sh) waits for `claimedReplicas` to reach one because a
timeout can also produce `Completed`. It checks the stored files, follows the
Sandbox's Pod UID and checks the proxy's read-only volume mount. It then
sends three requests through the proxy and checks the error bodies and the
[origin](origin.yaml) log. Run it once per fresh namespace.

```text
GET /reports/weekly -> 200
GET /reports/monthly -> 403
POST /reports/weekly -> 403
Only the weekly GET reached the origin.
```

For a timeout, inspect the claim's events. For an unexpected response,
check the origin log. Both denials must contain `policy_denied`. A
connection failure does not count.

```bash
kubectl -n openshell-reports describe sandboxclaim.agents.kruise.io weekly
kubectl -n openshell-reports logs reports
```

## Clean up

Delete only the disposable namespace you created for this run. Deleting
the claim alone leaves the allocated sandbox running.

```bash
kubectl delete namespace openshell-reports
```
