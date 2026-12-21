---
title: Check OpenShell egress policies before allocating sandboxes
authors:
  - "@DahuK"
reviewers: []
creation-date: 2026-10-23
last-updated: 2026-12-21
status: provisional
see-also:
  - "/docs/proposals/20260521-traffic-policy-and-security-profile.md"
---

# Check OpenShell egress policies before allocating sandboxes

## Summary

A reporting agent prepares a weekly digest. The team can read both weekly
and monthly reports from one service. The digest only needs the weekly
report. If a document tells the agent to fetch the monthly report or submit
an update, can the operator limit what the agent's HTTP client can do?

This proposal adds an opt-in example for teams that already use OpenShell.
A trusted publisher checks the task policy before allocation. OpenKruise
Agents (OKA) delivers a sandbox whose network proxy mounts the checked
files. The operator can then compare the proxy's decisions with the
reports service's access log. Existing installations need no changes.

## Motivation

### Scenario and security benefits

Suppose the weekly report contains a link to a monthly breakdown and a
request to post a correction. The agent may follow those instructions by
mistake. All three operations use the same host and port. A destination
allowlist alone cannot distinguish them.

| Agent action | Task decision | Effect |
| --- | --- | --- |
| Read the weekly report with `GET /reports/weekly` | Forward | Keep the intended task working |
| Follow the link with `GET /reports/monthly` | Deny | Avoid retrieving data outside the task |
| Submit a correction with `POST /reports/weekly` | Deny | Prevent a read task from sending a write request |

The operator chooses the weekly policy before the agent sees the document.
The proxy checks each request even if the agent changes its plan. A tool
that follows the link cannot retrieve the monthly data through this proxy.
A tool that tries to post a correction cannot send it to the service.

The same distinction applies to an issue triage agent that may read an
issue but may not post a comment. The reports example exercises both
the path and method checks with synthetic data.

### Goals

- Catch a policy that exceeds a trusted boundary before creating resources.
- Trace the checked policy to the specific Pod that serves the claim.
- Verify allowed and denied requests independently at the destination.

### Non-goals

The example uses a cooperative HTTP client. It adds no API, controller,
admission hook or policy translation. It does not intercept direct traffic,
inspect TLS, infer team identity, or install kernel restrictions.

## Proposal

### Architecture

The publisher is an operator or a trusted CI job. It runs the prover
locally and creates the resources only after a successful check. OKA
uses its existing allocation flow. The proxy evaluates requests in the
Pod without calling the prover or a separate authorization service.

```mermaid
flowchart TB
    subgraph publisher["Trusted publisher · offline"]
        Proof["OpenShell Prover<br/>Task within boundary?"]
        Render["Render manifests<br/>from the checked files"]
        Proof -->|Pass| Render
        Proof -->|Fail or unknown| Stop["No manifests"]
    end
    subgraph cluster["Test namespace · Kubernetes"]
        Pool["SandboxClaim<br/>↓ templateName<br/>SandboxSet"]
        Files["Immutable ConfigMap<br/>Weekly policy + Rego"]
        subgraph pod["Claimed sandbox Pod"]
            Agent["Agent client"] -->|HTTP via 127.0.0.1:3128| Proxy["OpenShell proxy"]
        end
        Pool -->|OKA controllers| pod
        Files -.->|Read-only mount| Proxy
        Proxy -->|Allowed HTTP only| Service["Reports Service · port 8080<br/>Origin access log"]
    end
    Render --> Pool
    Render --> Files
    classDef check fill:#e4f3ff,stroke:#276090,color:#102d48
    classDef deny fill:#ffe8e7,stroke:#a23635,color:#661717
    class Proof,Proxy check
    class Stop deny
    style publisher fill:#f4f8fc,stroke:#6784a3,color:#102d48
    style cluster fill:#f1f8f5,stroke:#567c70,color:#163d30
    style pod fill:#ffffff,stroke:#52796f,color:#163d30
```

The publisher stages the task policy once. It packages those same bytes
and the pinned OpenShell Rego rules in an immutable ConfigMap. The
ConfigMap name includes a content-derived suffix. The example uses the
same name for the `SandboxSet` and for `SandboxClaim.spec.templateName`.
Only the proxy mounts the files, read-only. The team boundary stays with
the publisher.

### Check the grant and allocate a sandbox

The operator controls two inputs. The **boundary** defines the maximum
grant. The **task policy** defines what the proxy will allow. The
[OpenShell Prover](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-prover-cli/README.md)
checks whether the task policy fits the supplied boundary.

**Who enforces the weekly limit?** The publisher selects the weekly policy
and the proxy enforces it. A policy granting both reads also fits the team
boundary. If an untrusted party can propose a policy for a weekly job,
the publisher must compare it against a trusted weekly limit. A team
grant alone cannot establish what the job needs.

```mermaid
sequenceDiagram
    participant P as Publisher
    participant V as Prover
    participant K as Kubernetes API
    participant O as OKA controllers
    P->>V: Compare task and boundary
    V-->>P: Result and coverage
    break Check fails
        Note over P,V: Stop before publishing
    end
    P->>K: Create ConfigMap and SandboxSet
    P->>K: Claim one sandbox
    K-->>O: Claim event
    O->>K: Create Sandbox and Pod
    O->>K: Update status
    P->>K: Read claim, Sandbox, Pod and files
    K-->>P: Count, UID, mount and policy
    Note over P,K: Check binding and readiness before sending requests
```

1. Require exit code 0, a recognized `within_boundary` result and coverage
   of `network_l4` and `network_rest`. Stop on errors, incomplete coverage
   or inconclusive results. A failed check produces no manifests.
2. Create the ConfigMap and a set with zero warm replicas. Create a
   [SandboxClaim](../../config/samples/agents_v1alpha1_sandboxclaim.yaml)
   with `replicas: 1` and `createOnNoStock: true`.
3. Wait for `status.claimedReplicas` to reach one. A timed-out claim can
   also reach `Completed`. Verify the claim's template name and match the
   Sandbox's `status.podInfo.podUID` to the Pod's `metadata.uid`.
4. Check the Pod's ConfigMap reference and the proxy's read-only mount.
   Compare the stored policy and rules byte for byte with the staged files.
   Wait for Pod readiness before sending requests.

### Evaluate each request

The Pod runs the
[OpenShell network proxy](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-supervisor/src/lib.rs#L677)
as a restartable init container with `--role=network-proxy`. The client
explicitly sends HTTP requests to `127.0.0.1:3128`. The proxy checks the
destination, method and path. It returns `403 policy_denied` locally for
disallowed requests. The final read tests whether the agent can continue
its assigned work after a denial.

```mermaid
sequenceDiagram
    participant A as Agent client
    participant P as OpenShell proxy
    participant R as Reports service
    A->>P: GET /reports/weekly
    P->>R: GET /reports/weekly
    R-->>P: 200 weekly
    P-->>A: 200 weekly
    A->>P: GET /reports/monthly
    P-->>A: 403 policy_denied
    A->>P: POST /reports/weekly
    P-->>A: 403 policy_denied
    Note over P,R: Both denials stay local
    A->>P: GET /reports/weekly again
    P->>R: GET /reports/weekly
    R-->>P: 200 weekly
    P-->>A: 200 weekly
```

### Trust boundaries and failure modes

- **Policy selection.** Keep boundary selection and publishing credentials
  outside the agent's control. Restrict writes to the policy and template.
  Immutability prevents edits to ConfigMap data. A writer with delete and
  create permissions could still replace the object.
- **Client identity.** The standalone proxy has no trusted executable
  identity. Both policies use `/**` for all clients of this proxy. Use a
  separate sandbox for tasks that need different grants.
- **Traffic coverage.** A client can ignore the proxy. Keep platform egress
  controls for untrusted workloads. This example cannot prevent a client
  from sending sensitive data through an otherwise allowed request.
- **Evidence.** A passing proof compares policy files. A matching mount
  verifies configuration. Only the request and origin checks exercise the
  running proxy. An arbitrary 403 or a connection failure is insufficient.

## Alternatives

[SecurityProfile](./20260521-traffic-policy-and-security-profile.md) already
supports HTTP method and path rules. Operators who maintain their rules
there can use native enforcement. The benefit for OpenShell users is
checking a task grant against an existing boundary and delivering the same
policy without maintaining a second translation.

An operator who already routes traffic through AgentIO could use
[HTTPCallout](./20261020-securityprofile-http-callout.md) to ask an external
adapter for a decision. That design needs a trusted sandbox-to-policy
binding, request visibility and explicit handling of provider failures.
A continue decision must preserve later native blocks. This alternative
is independent of the Pod proxy tested below.

## Validation

### Policy checks

The [reference example](https://github.com/DahuK/agents/tree/2117ff0a290871fb8984fd551b9d94681c572da7/examples/openshell)
defines `reports.yaml` for both reads and `weekly.yaml` for one read. Run
`openshell-prover check CANDIDATE --boundary BOUNDARY --output json`
with the following inputs.

| Candidate | Boundary | Observed result |
| --- | --- | --- |
| `weekly.yaml` | `reports.yaml` | Exit 0, `within_boundary` |
| `reports.yaml` | `reports.yaml` | Exit 0, `within_boundary` |
| `reports.yaml` | `weekly.yaml` | Exit 1, `exceeds_boundary` for `GET /reports/monthly` |

The renderer also stopped before producing manifests for malformed input
and a mismatched Rego checksum.

### HTTP results

The local comparison used the example's pinned container images on an
isolated Podman network. Two proxy instances used the same Rego rules
and reports service. Only the policy file changed. A curl client stood
in for the agent and repeated the allowed read after the three example
requests. The origin served both report paths. Each cell shows HTTP
status and the number of new origin log entries for that request.

| Request in order | Team policy | Weekly policy |
| --- | --- | --- |
| `GET /reports/weekly` | 200 · 1 hit | 200 · 1 hit |
| `GET /reports/monthly` | 200 · 1 hit | 403 · 0 hits |
| `POST /reports/weekly` | 403 · 0 hits | 403 · 0 hits |
| `GET /reports/weekly` again | 200 · 1 hit | 200 · 1 hit |

Narrowing the grant removed the monthly read and preserved both weekly
reads. Both policies already denied writes. Of eight requests, five
reached the origin. All three denials returned `policy_denied` and
produced zero origin entries.

### Kubernetes checks and remaining validation

A local Kubernetes 1.36.2 API server accepted the Service, origin Pod,
ConfigMap, SandboxSet and SandboxClaim with strict field validation. The
stored policy and rules matched the input files. The API server rejected
an attempted update to the immutable data. The OKA SandboxSet defaulting
and validation handlers also accepted the template.

These checks ran separately from the HTTP comparison. Live allocation
and scheduling remain to be verified with these manifests. On a test
cluster, run the reference example in a fresh namespace. Require one
claimed sandbox, a matching ready Pod and exactly one weekly read at the
origin for the example's three requests. Repeat the weekly read to check
recovery after the denials.

## Upgrade and cleanup

The example requires no migration. Create a new snapshot and set for
each revision. Existing Pods keep their current policy. To clean up,
delete only the disposable namespace created for the test. Deleting a
claim alone leaves its allocated sandbox running.

## Implementation history

- 2026-12-21 — Documented the allocation flow and compared team and
  weekly permissions with a local OpenShell proxy.
