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

A team can read weekly and monthly reports from one service. A task that
prepares the weekly digest needs only `GET /reports/weekly`. How can an
operator check that grant before allocating a sandbox and then verify which
requests reached the service?

Add an opt-in example under `examples/openshell`. A trusted publisher checks
the task policy with the OpenShell Prover and binds the checked bytes to a
`SandboxSet`. A `SandboxClaim` allocates a sandbox from that set. The example
then tests the OpenShell network proxy in the allocated Pod.

## Motivation

A host allowlist gives both tasks access to the same destination. Teams that
already write OpenShell REST policies want to check the method and path as
well. A successful check on a developer's machine leaves two questions open.
Did the claim select the intended template? Did its proxy use the checked
policy? The example makes both steps observable.

### Goals

- Stop before creating any sandbox resources if the check fails.
- Trace the policy from the checked file to a claimed Pod using existing APIs.
- Distinguish an explicit policy denial from an unreachable reports service.

### Non-goals

This example covers cooperative HTTP clients. It adds no controller, CRD,
admission hook, or policy translation. It does not assign task identities,
intercept direct connections, inspect TLS, or install kernel restrictions.

## Proposal

1. The operator supplies a boundary that permits `GET` on both report paths.
   A trusted publisher stages a weekly-only policy and runs
   [OpenShell Prover](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-prover-cli/README.md).
   Require a successful exit, a `within_boundary` result, and coverage of
   both `network_l4` and `network_rest`. Stop on errors, unknown results, or
   unsupported semantics.
2. Package the staged task policy and the matching OpenShell Rego rules in
   an immutable ConfigMap. Mount it read-only in the
   [network proxy](https://github.com/ai-openshell/openshell/blob/cc422a58be8d32c3909c9ac1679cb73506bd102e/crates/openshell-supervisor/src/lib.rs#L677)
   in `SandboxSet.spec.template`. Start with zero warm replicas.
3. Create a [SandboxClaim](../../config/samples/agents_v1alpha1_sandboxclaim.yaml)
   with `spec.templateName` set to that set and `createOnNoStock` enabled.
   Wait for `status.claimedReplicas` to reach one. A timed-out claim can also
   reach `Completed`. Check the ready Pod's volume and compare the stored
   policy and rules with the staged files.
4. Send three requests through the proxy from the claimed Pod. Check the
   response bodies and the access log of a dedicated reports service.

### Risks and mitigations

The standalone proxy has no trusted executable identity. Both policies
deliberately apply to all clients of that proxy. A client can ignore the
proxy. Keep existing egress controls in place for untrusted workloads.

The check compares policy files. It cannot attest to a running Pod or
prevent a writer from replacing a ConfigMap by deleting and recreating it.
Use a fresh test namespace, restrict writes to the publisher, and create
a new snapshot and set for each revision.

## Alternatives

Use [SecurityProfile](./20260521-traffic-policy-and-security-profile.md)
directly when the operator manages rules in OpenKruise Agents. That path
avoids a second proxy. Translating OpenShell policies would require defining
how to handle differences in rule semantics. A future
[HTTP callout](./20261020-securityprofile-http-callout.md) would also need a
trusted way to bind requests to policy revisions and handle service failures.

## Upgrade strategy

Existing workloads and installations require no changes. To remove the
example, delete its disposable namespace. Deleting a claim alone leaves
its allocated sandbox running.

## Test plan

| Check | Expected observation |
| --- | --- |
| Allow both paths under a weekly-only boundary | Reject the wider task before publishing |
| Allocate the weekly task | One ready Pod references the checked snapshot |
| `GET /reports/weekly` | HTTP 200 and one origin log entry |
| `GET /reports/monthly` | HTTP 403 with `policy_denied` and no origin entry |
| `POST /reports/weekly` | HTTP 403 with `policy_denied` and no origin entry |

## Implementation history

- 2026-10-23 — Initial proposal.
- 2026-12-21 — Limit the first example to existing sandbox APIs and HTTP.
