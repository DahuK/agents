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
reports service's access log. The example also verifies the reporter's
Linux process restrictions before sending any task requests. Existing
installations need no changes. A second phase describes what it would
take to launch the agent under the full OpenShell runtime.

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
- Verify the running reporter's process restrictions before exercising it.
- Verify allowed and denied requests independently at the destination.

### Non-goals

Phase 1 uses a cooperative HTTP client. It adds no API, controller,
admission hook or policy translation. It does not intercept direct traffic,
inspect TLS, infer team identity, load custom syscall filters or require
Landlock. It uses the container runtime's built-in process controls.

## Proposal

### Phase 1 architecture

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

### Check the reporter process before the first request

The Pod specifies a non-root UID and GID of 65534, disables service
account token automounting and requests
[RuntimeDefault seccomp](https://kubernetes.io/docs/tutorials/security/seccomp/).
Both containers drop all Linux capabilities and disallow privilege
escalation. The reporter also has a read-only root filesystem.

The verifier checks PID 1 and an exec process in the running reporter.
It requires the expected IDs, all five capability sets empty,
`NoNewPrivs: 1`, `Seccomp: 2` and a read-only root mount. A mismatch
stops the example before the client sends a request. Kubernetes and the
container runtime apply the restrictions. The verifier only observes the
result in the trusted test image. This check does not gate arbitrary
workloads at launch.

Filter mode confirms that a filter is active. Runtime defaults differ.
The optional `--require-unshare-denial` check runs a control command and
requires the pinned BusyBox applet to report permission denied for
`unshare(0)`. The call requests no new namespace. Its result cannot
establish the full syscall list or identify which control denied it.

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

The [reference example](https://github.com/DahuK/agents/tree/d0401ddc0a62d655293d5ee31aab3d243ffff000/examples/openshell)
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

### Kubernetes checks and live allocation

A local Kubernetes 1.36.2 API server accepted the Service, origin Pod,
ConfigMap, SandboxSet and SandboxClaim with strict field validation. The
stored policy and rules matched the input files. The API server rejected
an attempted update to the immutable data. The OKA SandboxSet defaulting
and validation handlers also accepted the template.

A separate run on a managed Kubernetes 1.37.2 cluster used the example
in a fresh namespace on Linux 5.10 x86-64. One claim yielded one sandbox.
Its Pod UID, immutable files and proxy mount matched. The reporter's PID 1
and exec process passed the process checks. The root mount was read-only.
The optional `unshare(0)` probe reported permission denied. In a local
Podman comparison the same image also showed filter mode but allowed the
zero-flag call. The optional check correctly failed there.

On the claimed Pod the weekly read returned 200, the monthly read and
write both returned 403 with `policy_denied`, and the origin logged only
the weekly read. Repeating the weekly read returned 200 and added exactly
one origin entry. This run exercised the explicit HTTP proxy and the
container's process baseline. It did not exercise the phase 2 launcher.

### Additional experiments and their limits

**Process restrictions.** A separate Linux amd64 experiment used a
trusted launcher to install 21 extra syscall denials before the reporting
task. The container kept `RuntimeDefault` and no capabilities. An empty
`memfd_create` succeeded before installation and returned `EPERM` in
both the restricted process and its child. The filter count rose from
one to two. The task returned 200, 403, 403 and 200 with exactly two
weekly reads at the origin. An offline BPF interpreter checked all 21
deny entries and four permitted operations. Only the empty file probe
measured the extra filter's effect on a live syscall.

An independently launched Kubernetes exec process still had one filter.
A task launcher can protect its descendants only. Use this technique
only when the platform controls every entry point. The portable example
keeps the Kubernetes baseline and does not ship this experimental launcher.

**AgentIO callout.** A separate
[loopback integration test](https://github.com/DahuK/agentio/tree/5ffecec200bb123bc589c5f3bf5d4524d52d1902/extensions/epe/pkg/testing/securityprofile/testdata/openshell)
used Envoy, AgentIO's gRPC external processor, an OpenShell REST adapter
and a TLS origin. Of 13 requests, six reached the origin. Four policy
denials, one native block after a continue and two failure cases produced
no origin hits. A nonmatching workload retained access during provider
failure. The test injected synthetic workload attributes and used an
in-memory profile store. Deployed gateway routing, OAuth delegation and
trusted identity propagation require separate validation.

## Phase 2 design — launch agents under the OpenShell runtime

**Status** — Proposed follow-up. Phase 1 remains independently deployable.
A workload that requires runtime enforcement must never fall back to an
explicit proxy. No new OKA resource or default is proposed here.

Consider two programs in the same sandbox. The reporter may fetch the
weekly report and write a draft under `/work/out`. A helper that parses
the report needs neither outbound access nor the ability to change the
reporter's files. A shared endpoint policy cannot tell the two clients
apart. The next phase would launch workloads under a trusted runtime,
identify the calling executable for network decisions and restrict file
access before execution. Give a helper its own sandbox when it requires
a different filesystem grant. Treat scripts sharing an interpreter as
the same principal unless the runtime can establish a stronger identity.

### What changes at the enforcement boundary

| Control | Phase 1 example | Phase 2 target |
| --- | --- | --- |
| Launch | OKA starts the reporter container. The operator runs curl through exec. | OKA prepares a restricted Pod. The supervisor confirms the boundary before the runtime launches any agent or later exec. |
| Network | The standalone proxy checks HTTP requests that the client sends to it. | The runtime mediates sockets and DNS. The supervisor applies executable, destination and visible application rules. A platform fence closes direct egress. |
| Process | Kubernetes sets UID, GID, capability, escalation and default seccomp controls. | The runtime also hardens the launcher and children, restricts syscall arguments and mediates selected operations with seccomp notifications. |
| Files | The reporter root and proxy policy mount are read-only. | Landlock applies an allowlist of readable and writable paths to the workload before exec. |
| Identity and secrets | The publisher picks one policy. This example has no user delegation or provider credentials. | A verified grant binds one tenant and task to one sandbox generation. The supervisor supplies approved upstream credentials only after authorization. |
| Changes and audit | A new policy snapshot requires a new set. Inspect the proxy and origin logs. | Track policy generations, credential expiry and per-request decisions. Replace the sandbox for static process or filesystem changes. |

### Component ownership

```mermaid
flowchart TB
    subgraph control["Trusted control plane · proposed"]
        ID["OAuth issuer"] -->|Verified subject and scope| P["Task publisher<br/>Boundary check + binding"]
        P -->|Task policy and expiry| G["OpenShell Gateway<br/>Policy and provider assignments"]
        G -->|Allocation request| D["Proposed OKA compute driver"]
        D -->|Claim and watch| O["OKA controllers<br/>Sandbox and Pod lifecycle"]
    end
    O -->|Prepare restricted Pod| R
    D -.->|Sandbox UID + Pod UID| G
    G -->|Session and policy generation| S["Trusted OpenShell supervisor<br/>Network policy + credential injection"]
    subgraph pod["Claimed workload · direct egress fenced"]
        R["openshell-sandbox<br/>Kernel checks and launch"]
        R -->|After confirmation| A["Agent and children<br/>Seccomp + Landlock"]
        A -->|Mediated sockets| R
    end
    R <-->|Authenticated Sandbox Protocol| S
    S -->|Permitted requests| E["Platform egress controls<br/>Optional AgentIO gateway"]
    E -->|Permitted by both| API["Reports service"]
    classDef trusted fill:#e4f3ff,stroke:#276090,color:#102d48
    classDef restricted fill:#ffe8e7,stroke:#a23635,color:#661717
    class G,S,P,D trusted
    class A restricted
    style pod fill:#f1f8f5,stroke:#567c70,color:#163d30
    style control fill:#f4f8fc,stroke:#6784a3,color:#102d48
```

- **Task publisher.** The platform owner sets the maximum grant. A tenant
  administrator narrows it to the team's resources. The publisher validates
  the delegated OAuth grant with the issuer, checks audience and expiry,
  resolves team membership from a trusted directory and selects a reviewed
  task policy. It rejects missing bindings or grants outside any applicable
  limit. The prover checks supported policy domains offline. It cannot
  authenticate the caller or decide which team owns a report.
- **OpenShell Gateway and a proposed OKA compute driver.** Use the
  [extension driver interface](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/docs/how-it-works/sandboxes/runtimes.mdx#extension-drivers)
  to translate an allocation into an OKA claim. OKA alone manages the
  Sandbox and Pod. The driver watches their UIDs and returns the trusted
  runtime endpoint. Use a dedicated template and pool for this mode.
  Disable direct workload exec, attach and unrestricted egress through
  platform access controls. Only the trusted launcher may start tasks.
- **[Supervisor](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-supervisor/README.md).**
  Keep the supervisor and real provider credentials outside the workload.
  The supervisor confirms the isolation boundary, applies policy to
  mediated traffic and injects credentials only for an approved endpoint.
  HTTPS operation checks require trusted TLS inspection. Enable protocol
  rules such as MCP tool selection only where the interceptor can decode
  the operation. Reject opaque traffic when the grant requires inspection.
- **[Sandbox runtime](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-sandbox/README.md).**
  Start `openshell-sandbox` in the workload boundary. It qualifies the
  kernel, prepares the restricted child, observes process identity and
  hands network operations to the supervisor over the authenticated
  Sandbox Protocol. An outer network policy must independently restrict
  the Pod to its designated control and mediation paths.
- **AgentIO, when deployed.** Keep the platform's egress restrictions.
  With a trusted upstream identity binding, an existing `HTTPCallout` can
  consult an external decision service. Select a single owner for TLS
  inspection and for each credential. Never infer the original tenant
  from a shared supervisor's source IP. A denial at either layer wins.

### Allocation, execution and revocation

```mermaid
sequenceDiagram
    participant P as Task publisher
    participant G as Gateway + proposed driver
    participant O as OKA
    participant S as Supervisor
    participant R as Sandbox runtime
    P->>P: Validate delegated grant and prove task boundary
    P->>G: Create task with expiry and checked policy
    G->>O: Claim restricted sandbox
    O-->>G: Sandbox UID and Pod UID
    G->>G: Bind tenant, task, UIDs and generation
    G->>S: Assign policy and trusted runtime endpoint
    S->>R: Attach and request boundary evidence
    R-->>S: Process, Landlock and socket probe results
    break Missing evidence or stale binding
        S-->>G: Reject launch
        G->>O: Release allocation
    end
    S->>R: Confirm boundary and start agent
    R->>S: Request connection with process identity
    S->>S: Check destination and visible operation
    S-->>R: Return response or deny
    P->>G: Revoke task or expire lease
    G->>S: Stop new requests and withdraw credentials
    G->>O: Terminate sandbox and invalidate binding
```

1. Validate the user or service grant. Bind issuer, subject, tenant,
   approved task ID, expiry and policy digest to the assigned Sandbox
   UID, Pod UID and runtime generation. Resolve this mapping in trusted
   control-plane state. Ignore caller-supplied team headers and request
   IDs for authorization. Keep bearer tokens out of labels and logs.
2. Require the supervisor to confirm the runtime's
   [native Linux evidence](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-sandbox-backend/src/boundary_protocol.rs#L100-L161).
   The pinned backend requires Landlock ABI 3 or later and a real allow
   and deny check. It also tests seccomp listener creation, notification
   round trips, ID validation, file descriptor injection with `ADDFD_SEND`,
   process observation, DNS, TCP and loopback confinement. Test the exact
   outer runtime profile. `Seccomp: 2` alone cannot establish those results.
   Leave an unqualified allocation unavailable to the agent and release it.
3. After confirmation, start the agent. Log the binding ID, policy
   generation, verified executable, decision and reason without secrets
   or query strings. Require an acknowledged policy revision before
   exposing new permissions. A replacement Pod requires a new binding.
4. On expiry or revocation, deny new operations, withdraw credentials,
   terminate existing streams and stop the sandbox. Reconcile interrupted
   cleanup by UID. Invalidate the old assignment even if a new Pod uses
   the same name. Enforce a local lease deadline during disconnection.

### Acceptance criteria for the follow-up

- On an unqualified kernel, a missing Landlock or notification result
  prevents launch. Test with the actual container runtime and its outer
  seccomp profile. A Pod reaching Ready cannot substitute for confirmation.
- The approved reporter can read weekly data and write in its output
  directory. An unapproved executable, a direct connection, an off-policy
  path, a forbidden syscall and a write outside that directory all fail.
  Repeat from a child process and through the supported exec path.
- Run the same request as two tenants and under two tasks. Check that
  forged headers, expired delegation, a replaced Pod and a stale policy
  generation cannot reuse the first grant. Neither denied requests nor
  their credentials reach the origin.
- Revoke a task with a live connection, then interrupt the supervisor.
  Verify that the old session cannot continue, logs identify the deciding
  generation, and unrelated tasks retain their grants. Roll back by
  stopping new runtime allocations and draining the dedicated pool.

## Upgrade and cleanup

The example requires no migration. Create a new snapshot and set for
each revision. Existing Pods keep their current policy. To clean up,
delete only the disposable namespace created for the test. Deleting a
claim alone leaves its allocated sandbox running.

## Implementation history

- 2026-12-21 — Compared team and weekly policies locally, verified a
  claimed sandbox's process controls and HTTP results on Kubernetes,
  and documented the proposed runtime integration.
