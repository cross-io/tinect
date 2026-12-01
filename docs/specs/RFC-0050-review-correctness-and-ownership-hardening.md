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

Topology has global LSA and stored-neighbor budgets. Existing-origin renewal at
capacity remains valid when it does not increase the counts. Replacement that
would exceed a budget is rejected instead of evicting authoritative LSAs.
Capacity generations are allocated from a topology-wide monotonic sequence;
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

Final relay OPEN installation and Link teardown serialize binding and both
label directions through the same state owner. Installation rechecks duplicate
and closed state, including a reverse label owned by another incoming Link.
Multiple legal rejection candidates fail closed rather than selecting one by
hash iteration. Abort cleanup has the expected incoming and outgoing Link
instances even if teardown already removed the binding, and removes each label
only when it still points at that exact peer. No standard mutex guard is held
across network admission or Tokio awaits; filtered binding iterators do not
retain a read guard while acquiring the mutation lock.

### 4. Host resource ownership

`NetworkResources` retains the TUN handle from creation until supervised tasks
stop and other network resources have been cleaned. Waiting for a first Link or
choosing transit-local mode cannot silently drop the only handle.

The management listener binds before Link or host-network setup. Existing
regular files, symlinks, foreign-UID sockets, and active sockets are failed
closed; only a stale locally-owned socket can be replaced. Its guard records the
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
ownership, even if a later installation step fails. Failed installation
preserves this partial token for `NetworkResources`, and an immediate rollback
failure is appended to the original installation error rather than discarding
that token. Before reinstalling a prefix, dynamic reconciliation cleans any
uncommitted retained route; it never snapshots its own leftover route as an
administrator predecessor. Failed synchronization publishes the retained token
to the same shutdown ledger as successful synchronization.

Cleanup attempts every owned item and reports aggregate failures. Already-absent
objects are idempotent success, including an empty token with no TUN. A nonempty
token cannot be discarded merely because the TUN lookup failed. Startup rollback
preserves the original failure and records cleanup failure, while normal
shutdown records and returns cleanup failure. macOS exit NAT uses an
instance-specific anchor derived from the effective TUN name.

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
- Topology admission, generation reuse, dense path search, and path-length
  boundaries have deterministic positive and rejection tests.
- Empty ACL, exact-address, IPv4/IPv6 sibling-prefix, legacy bridge, and return
  paths cover both allowed and denied traffic.
- Wrong-Link/Circuit DNS responses leave pending queries intact; task and
  cancellation tests prove bounded upstream admission.
- Invalid/unrelated OpenReject cannot alter relay state. Blocked forwarding,
  duplicate/late feedback, Link replacement, downstream restart, and OPEN/Link
  teardown interleavings leave no stale labels and converge in bounded time.
  Privileged tests include direct and two-relay Circuits.
- Delayed first-Link and transit-local tests retain TUN. Status guard tests
  protect regular files and replacement sockets. Route tests restore an
  administrator route after partial failure and normal shutdown. A later-prefix
  installation failure combined with injected rollback/restoration failure
  retains the complete token; ordinary cleanup retry restores the administrator
  route and removes the pinned underlay host route.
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
Link replacement, loss, delay, and duplicate underlay packets. Coverage and all
other network integration checks pass in CI run `46640094188`.

## Open Questions

None. Performance tuning beyond the required bounds is intentionally deferred
until measurements establish a hot path.
