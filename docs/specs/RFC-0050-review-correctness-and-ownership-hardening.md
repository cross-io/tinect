# RFC-0050: Review correctness and ownership hardening

- Number: RFC-0050
- Title: Review Correctness and Ownership Hardening
- Status: Implemented
- Created: 2026-12-01
- Last updated: 2026-12-01

## Background and Problem

A repository-wide review found a group of related correctness and ownership
failures. Stable LSA renewals stopped propagating through relays, some decrypting
paths skipped the egress policy, Circuit DNS responses were not bound to their
originating Circuit, and relayed OPEN rejection could mutate state before its
signer and role were authenticated. Independent host-resource problems allowed a
TUN or status socket to outlive its owner, administrator routes to be replaced
without restoration, cleanup failures to be discarded, and macOS instances to
flush each other's PF rules.

These are not reasons to merge the existing protocol layers. The fixes retain
RFC-0008's Circuit identity rules, RFC-0016's reliable topology stream,
RFC-0022's path-binding generations, RFC-0027's egress boundary, RFC-0040's
resource ownership, RFC-0044's route ownership, RFC-0046's lifecycle feedback,
and RFC-0048's bounded-state rules.

## Goals and Non-goals

### Goals

- Renew valid topology state through every relay without waking Circuit
  reconciliation when the path semantics did not change.
- Make topology, path search, DNS tasks, and DNS socket waits explicitly bounded.
- Enforce one egress decision at every final decrypting data path while keeping
  relay forwarding opaque and authenticated return traffic separate.
- Authenticate control-message signatures and path roles before relay mutation;
  make exact local cleanup independent of forwarding success or cancellation.
- Give TUN, status socket, route, firewall, and PF resources explicit ownership,
  rollback, idempotent cleanup, and observable cleanup failures.

### Non-goals

- No self-hosted CI trust-model change.
- No hot reload, wire-format version negotiation, flow stickiness, or multipath.
- No performance rewrite of the forwarding hot path unless required to establish
  the bounds described here.
- No compatibility guarantee for invalid configurations or previously unsafe
  behavior. Updates remain atomic daemon restarts.

## Design

### 1. Topology renewal and admission

A batch topology application returns two independent facts: accepted newer LSAs
to fan out, and whether path-relevant generation changed. Stable renewals fan
out without waking Circuit workers. Replayed, expired, malformed, or
unauthenticated messages do neither. Snapshot application remains staged and
atomic. Pruning an expired edge and restoring an expired LSA are semantic
changes even when its neighbor list is unchanged.

Topology has global LSA, stored-neighbor, and Snapshot wire-byte budgets. The
byte budget accounts for control-frame overhead and actual chunk boundaries in
the common local/remote admission path, with pruning reducing the space used by
future Snapshots. Existing-origin renewal at capacity remains valid when it
replaces its previous size and counts. Replacement that would exceed a budget is
rejected instead of evicting authoritative LSAs, and cannot create state that
receivers could never reassemble. Capacity generations use a topology-wide
monotonic sequence;
entries for removed edges may be reclaimed because re-adding an edge obtains a
new generation.

Ordinary unconstrained path search uses deterministic Dijkstra. Waypoint-aware
simple-path search retains the current preference ordering but stores only the
incumbent and has a deterministic expansion budget. Exhaustion fails closed.
Automatic and configured path lengths are capped by `MAX_OPEN_PATH_HOPS`.

### 2. Egress and Circuit DNS

Every final decrypting path owns an `EgressPolicy`; absence of configured ACL
entries is not absence of policy. Empty `allowed_local_ports` retains the
existing default of allowing only known sources to exact local TUN addresses,
and all nonlocal destinations still require `allowed_routes`. Local delivery
compares configured host addresses exactly rather than matching the containing
CIDR. Public keys and derived node IDs map to the same known peer where a
legacy bridge supplies the latter. Return traffic remains governed by Circuit
authorization, not export ACL.

A DNS response is accepted only for the pending query's exact first-hop Link
instance, Circuit ID, and token. This check precedes error completion or chunk
mutation. Exit-side upstream queries require a nonblocking global and
per-Circuit in-flight permit. Permits are RAII-owned by supervised tasks and
are released on completion, failure, or cancellation. Saturation returns a
bounded authenticated status response or rejects without spawning; it never
creates an unbounded queue.

### 3. Relay OPEN results and installation

Relayed `OpenReject` must have a valid result signature and a signer in the
stored path suffix downstream of the current relay. The signer can therefore be
an actual downstream rejecting relay or the exit. An invalid or unrelated signer
cannot be forwarded or reclaim state. Source-side waiters retain their existing
allowlist as final authority.

For an authenticated rejection, exact binding lookup, downstream-role check,
binding/deadline removal, both relay-label removals, and tombstone insertion
happen synchronously before any network await. The captured reverse Link is used
for best-effort forwarding afterward. A late result cannot look up and destroy a
replacement binding.

Final relay OPEN installation, Link teardown, and lease expiry serialize binding
and both label directions through the same state owner. Installation rechecks
duplicate and closed state, including a reverse label owned by another incoming
Link. A rejection selects the exact binding identified by its installed reverse
label, even when another duplicate OPEN is pending. A missing or conflicting
owner fails closed; a directory Link is not a substitute for ownership proof.
Abort cleanup has the expected incoming and outgoing Link instances even if
teardown already removed the binding, and removes each label only when it still
points at that exact peer. No standard mutex guard or filtered binding iterator
borrow is held across a mutation lock acquisition or Tokio await.

### 4. Host resource ownership

`NetworkResources` retains the TUN handle from creation until supervised tasks
stop and other network resources have been cleaned. Waiting for a first Link or
choosing transit-local mode cannot silently drop the only handle.

The management listener binds before Link or host-network setup. Existing
regular files, symlinks, foreign-UID sockets, and active sockets are failed
closed; only a stale locally-owned socket can be replaced. A nonblocking socket
probe treats in-progress/backlog-full connections as occupied and reclaims the
pathname only after an explicit connection refusal. Its guard records the
bound socket identity and unlinks the pathname only while it still identifies
that same socket. Application shutdown never performs an unguarded pathname
removal.

Linux overlay installation preserves complete routes displaced by replacement,
including a same-length route of the other address family being excluded from
that snapshot. The ownership token restores predecessors in reverse order after
removing Tinect's route during partial rollback, dynamic withdrawal, and
shutdown. This preserves deliberate default-route takeover without silently
deleting an administrator route.

Each successful kernel mutation is recorded immediately in caller-owned
ownership, even if a later installation step fails. Restored routes preserve
their kernel route flags, including `onlink` gateway semantics. Failed
installation preserves residual ownership for `NetworkResources`, and an
immediate rollback failure is appended to the original installation error.
Successful rollback removes its ownership debt. Remaining deletion and
predecessor-restoration work are tracked separately, so retrying a failed
restoration never deletes the predecessor it just restored. A deleted TUN's
attached routes are already gone, but predecessor restoration still proceeds.

Route operations publish their residual token through a persistent watch
result. Supervised cancellation does not abort the platform operation or lose
an unconsumed result; `NetworkResources` joins those results before final
cleanup with a bounded wait and retains unfinished operations on timeout.
Before reinstalling a prefix, dynamic reconciliation cleans any uncommitted
retained route; it never snapshots its own leftover route as an administrator
predecessor. Partial withdrawal updates active prefixes according to actual
residual ownership, and failed addition rollback retains only failed residuals.
Failed synchronization publishes retained ownership to the same shutdown ledger
as successful synchronization.

Cleanup attempts every owned item and reports aggregate failures. Already-absent
objects are idempotent success. A failed cleanup retains the full owner and TUN
and retries with bounded backoff until recovery completes; it must not return
and drop the only handle capable of restoring predecessors. Startup rollback
preserves the original startup failure while recovery completes. Normal shutdown
records the most recent cleanup failure and remains in degraded shutdown while
cleanup is still unable to complete. macOS exit NAT uses an instance-specific
anchor derived from the effective TUN name.

### 5. UDP socket-pool notification

Waiters register `Notified` before examining capacity, including the second
capacity-race wait. Repeated lease releases therefore cannot disappear between
a capacity check and sleep. The existing bounded socket pool and `notify_one`
release remain; no extended timeout substitutes for this ordering.

## Security and Compatibility Impact

Unknown sources and nonlocal destinations become fail-closed where decryption
previously omitted an egress decision. This intentionally removes unsafe
behavior. Valid known-source local delivery, full-tunnel route takeover,
multiple Circuit exits, downstream relay rejection, and opaque relay forwarding
remain supported.

The changes do not alter DATA encryption or allow relays to authorize plaintext.
Authenticated role checks happen before lifecycle mutation. Resource caps reject
new state instead of dropping newer valid state or extending leases.

## Test and Acceptance

- Stable four-node topology survives more than two LSA TTLs while renewal
  fanout does not cause another OPEN or reconciliation generation change.
- Topology admission, generation reuse, dense path search, path-length, and
  aggregate encoded Snapshot byte boundaries have deterministic positive and
  rejection tests, including existing-origin renewal at the boundary.
- Empty ACL, exact-address, IPv4/IPv6 sibling-prefix, legacy bridge, and return
  paths cover both allowed and denied traffic.
- Wrong-Link/Circuit DNS responses leave pending queries intact; task and
  cancellation tests prove bounded upstream admission.
- Invalid/unrelated OpenReject cannot alter relay state. Blocked forwarding,
  duplicate/late feedback, Link replacement, downstream restart, and OPEN/Link
  teardown interleavings leave no stale labels and converge in bounded time.
  Privileged tests include direct and two-relay Circuits.
- Delayed first-Link and transit-local tests retain TUN. Status guard tests
  protect regular files and replacement sockets using nonblocking liveness
  probing. Route tests restore administrator routes after partial failure and
  normal shutdown, preserving kernel flags and predecessors after TUN removal.
  Distinct injected deletion and restoration failures retain their respective
  residual work without replaying completed recovery, and ordinary cleanup
  converges while removing owned underlay host routes. Cancelling the logical
  worker before consuming a route-operation receipt still lets final cleanup
  collect the residual token and restore the administrator route.
- `cargo fmt --check`, strict Clippy, workspace tests, strict rustdoc, and the
  relevant privileged network matrix all pass without leftover namespaces,
  TUN devices, routes, sockets, or firewall rules.

## Implementation Record

The implementation landed on the `hardening/review-followups` branch. Unit tests,
strict Linux Clippy and workspace tests, strict rustdoc, ShellCheck and privileged
namespace tests cover renewal propagation, bounded topology capacity and hop-limited
search, exact egress matching, DNS response identity and admission, relay signature
roles, status ownership, TUN retention, displaced-route restoration, cleanup failures,
and per-instance macOS NAT anchors. The privileged CI matrix also passes stable
four-node TTL renewals and direct/two-relay fault injection with downstream restart,
Link replacement, loss, delay, and duplicate underlay packets. Follow-up review
also covered exact reverse-label ownership during rejection and expiry,
Snapshot-wide byte admission, cancel-safe residual route ownership, and
retained-owner recovery after cleanup failures and a transient injected failure.
Linux quality, coverage, ShellCheck, and the complete network matrix pass for
implementation head `9f21cc6` in CI run `46657639128`.

## Open Questions

None. Performance tuning beyond the required bounds is intentionally deferred
until measurements establish a hot path.
