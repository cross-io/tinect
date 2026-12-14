# RFC-0051: Module Ownership Consolidation

- Number: RFC-0051
- Title: Module Ownership Consolidation
- Status: Implemented
- Created: 2026-12-13
- Last updated: 2026-12-14

> This RFC continues [RFC-0045](RFC-0045-architecture-boundaries-and-simplification.md).
  RFC-0045 set the boundaries between core, transport, dataplane, runtime and platform. This RFC
  removes the duplicated implementations, stringly-typed values and split ownership that were
  still present inside and across those boundaries. It changes no wire format, signature
  transcript, configuration field, CLI output or installed ruleset.

## Background and Problem

A review of the whole repository after RFC-0050 found the same kinds of defect in most layers:

1. **Divergent copies.** Several algorithms existed two or three times, and the copies had
   already drifted apart:
   - The fake-TCP receive-id table replaced a live Link on duplicate registration; the UDP copy
     refused it.
   - The FakeIP transport parser trusted header offsets that the return-path parser bounded.
   - `runtime::circuit_statuses` left out the domain-route destinations that the reconciler
     included.
   - Only two of the five daemon-owned nftables tables were replaced on start.
   - The dataplane carried about eight checksum implementations and four IPv6 extension-header
     walks.
2. **Stringly-typed protocol values.**
   - Node identities were hex `String`s.
   - Keys and signatures were base64 `String`s that were decoded again, with `expect`, wherever
     they were used.
   - Reject reasons were compared as formatted text (`"code:11"`).
   - Send rejections and relay errors were matched by message prefix.
3. **Split ownership of one piece of state.**
   - A circuit binding's lease deadline, tombstone, relay labels and exit authorization lived in
     five structures behind five locks. Each teardown path open-coded a different subset of the
     cleanup, and expiry could race a duplicate OPEN.
   - Per-Link topology synchronization state lived in `carrier::Link`.
   - Daemon startup had a `rollback()` path that had drifted away from shutdown.
4. **An inverted crate topology.** The binary owned the daemon. Library items had to be `pub`
   only so the binary could reach them, the dead-code lint could not see the real call graph, and
   test fixtures were duplicated in both crates.
5. **Runtime OS dispatch.** The platform layer chose its behaviour three different ways: matches
   on `std::env::consts::OS`, cfg'd stubs, and cfg'd duplicates of whole functions.
6. **Configuration parsed lazily.** Raw YAML strings (URLs, keys, nft targets) travelled into the
   runtime and were parsed again at each use. Defaults were declared in more than one place.

## Goals and Non-goals

Goals:

1. One implementation per algorithm. Where callers need different policies, they share the
   mechanism and keep the policy at the call site.
2. Protocol values are typed at decode time and never parsed again.
3. Each piece of mutable state has one owner and one lock, and every teardown path goes through
   that owner.
4. The library owns all code. The binary is a single call to `cli::run`.
5. The platform backend is chosen at compile time behind one facade.
6. Configuration is parsed and validated once, into types that hold only parsed values.

Non-goals:

- Apart from the declared behaviour changes, no change to the wire format, signature transcripts,
  configuration schema, CLI output, status output, metric labels or installed rulesets. Golden
  vectors (`src/control/golden_tests.rs`, `src/carrier/golden_tests.rs`) and nftables transaction
  digests pin the wire format and the rulesets.
- No new feature, no hot reload, no new platform.
- No performance redesign. Hot-path changes are limited to dropping per-packet allocation,
  locking or scanning that the restructuring made unnecessary.

## Terminology

- **Owner:** the one value whose methods are the only way to create, change and release a piece
  of state.
- **Characterization test:** a test added before a refactor that pins the current behaviour, so
  the refactor can show that it kept that behaviour.
- **Interface:** the wire format and signature transcripts, the configuration schema, CLI and
  status output, metric labels, installed rulesets and routes, and how packets are handled.
- **Declared behaviour change:** an interface difference this RFC lists explicitly. Every other
  interface behaviour is preserved. Error messages and log text are diagnostics, not interface:
  the RFC lists notable diagnostic changes but does not promise identical text.

## Design

The work is split into nine changes. Each subsection gives the structural decision, any declared
behaviour change, and what was deleted.

### 1. Divergent duplicates

- `ReceiveIdRoutes` owns registration, receive-id parsing, the 1024-datagram queue bound and
  dispatch for both bare underlays. A duplicate registration is now refused by both underlays.
  `ReaderShutdown` owns the shutdown signal. The fake-TCP reader upgrades its weak socket
  reference only after a packet arrives, so dropping the last handle runs `Drop` promptly.
- `Config::circuit_destinations` is the only definition of the circuit destination set.
- Every daemon-owned nftables install is an atomic replace:

  ```text
  install(name, families, build):
      batch = []
      for family in families:
          batch += [ADD table, DEL table, ADD table]   // the first ADD makes the DEL infallible
      build(batch)                                     // chains and rules
      if build fails or commit(batch) fails:
          // a crashed predecessor's rules must not stay live
          delete(name, families), best effort
          return error
  ```

Declared behaviour changes:

- A duplicate fake-TCP receive-id registration is refused instead of replacing the live Link's
  sender, and dropping the last fake-TCP socket handle no longer waits for another packet.
- FakeIP refuses truncated TCP, UDP and ICMP headers and ICMP Echo carried in the wrong IP family.
  A truncated return packet on a port-remapped flow used to panic while holding the FakeIP mutex.
- A destination reachable only through domain routes now has a status row, so its OPEN-worker
  and migration status writes are no longer dropped.
- The exit and TUN-input tables and the fake-TCP RST guard are now replaced on start as well,
  instead of having rules appended to a leftover table.

### 2. Crate topology and library surface

- The daemon, the runtime composition root and the CLI move into the library, and `main.rs` only
  calls `cli::run`. `DaemonSupervisor` and `TaskGroup` move into a low-level `task` module, so the
  dataplane no longer depends on the composition layer.
- Every module except `cli` is crate-private, so rustc's dead-code lint sees the real call graph.
  The items it reported as unreachable are deleted. These include the `routing` module,
  `reconcile::next_state`, `Router::replace_paths`, superseded timing constants, unused dataplane
  helpers and platform stubs.
- `#[cfg(test)] test_support` owns the shared fixtures. They replace six `LinkHandle` doubles and
  several duplicated helpers:
  - the minimal config and a `Peer` builder;
  - a scriptable `LinkHandle` double;
  - the loopback Link pair;
  - `wait_until`;
  - the privileged netns gate.
- Synchronous locks use `parking_lot`, because lock poisoning is not part of the daemon's error
  model.

### 3. Typed identity and one codec

- `NodeId([u8; 16])` replaces hex `String` identities. Its `Display` output is the previous hex
  text.
- Control, OPEN, LSA and handshake messages carry `VerifyingKey` and `Signature` values. These are
  decoded and validated once, and `identity::verify` is the only signature check.
- `ControlKind` is the single source of wire kind numbers. Each signed lifecycle message writes
  its fields through one function, which both the wire body and the signature transcript use:

  ```text
  encode(msg)     = frame(kind, fields(msg) || public_key || signature)
  transcript(msg) = kind || fields(msg) || extra(msg) || public_key   // the same fields() call
  extra(OpenAck)  = retryable=0 || reason=0   // OpenAck signs the OpenReject field layout
  ```

  `HandshakeFrame` does the same for Hello and HelloAck.
- `NodeDirectory` is built once from the loaded signing key and the configured peers. Name,
  identity and key lookups go through it, so the runtime no longer re-reads the key file or
  re-hashes peer keys.
- `wire::Writer::{raw, prefixed}` and `wire::Reader::{raw, prefixed}` are named symmetrically.
  `wire::Error::{UnknownKind, Invalid}` replace the places that misused `Truncated`.

Notable diagnostic change: a frame with an unknown kind or an invalid value is now reported as
such rather than as truncated or as an invalid boolean.

### 4. Circuit state ownership

- `OpenRejectReason` and `CircuitBrokenReason` are `#[repr(u16)]` enums. The wire fields stay
  raw `u16`, so unknown codes from other implementations still decode exactly as before.
- `RelayError` and `SendRejection` replace string-matched errors. Metric labels are derived from
  the variant in one place and are unchanged.
- The lease managers move into `circuit::lease` and use synchronous locks: `CircuitOpenManager`
  owns the source's circuit leases, and `SessionManager` owns the receiver sessions that exit-side
  OPEN acceptance and source-side return traffic install.
- `RouterPolicy` collects relay permissions, known sources, manual paths and the transit policy
  once, at construction. The tokio `RwLock` setters are deleted.
- `BindingTable` owns every binding, together with its lease deadline, tombstone, relay labels and
  the exit count, under one lock:

  ```text
  bind(key, binding):
      reject if key in live or key in closed
      reject an exit binding if exits == MAX_EXIT_BINDINGS
      live[key] = binding; deadlines.insert(key); exits += 1 if exit binding

  install_labels(key, incoming):
      outgoing = live[key].outgoing
      reject if another binding owns (outgoing, circuit) or (incoming, circuit)
      labels[outgoing][circuit] = incoming
      labels[incoming][circuit] = outgoing

  unbind(key):                    // shared by every removal
      binding = live.remove(key); deadlines.remove(key); exits -= 1 if exit binding
      remove both labels if they still name this binding

  teardown(key):                  // expiry, CLOSE, relay abort, relay reject
      unbind(key)
      closed.insert(key)          // same critical section: a replayed OPEN cannot resurrect it

  release_link(link):             // the Link closed
      unbind every binding that arrives on or leaves through link
      drop the tombstones of bindings that arrived on link   // no OPEN can arrive on it again
  ```

- `CircuitRuntime::{release_link, release_circuit}` is the daemon's only entry point for
  releasing circuit state.

Declared behaviour changes:

- The concurrent-reopen race is fixed.
- A relay refuses a label that another binding owns, in either direction.
- If a relayed RENEW cannot be forwarded, the relay now breaks the upstream circuit instead of
  leaving it to expire.

### 5. Daemon orchestration

- `application::RunningDaemon` owns the configuration, the runtime, the supervisor and the
  `NetworkResources` ledger, plus the healthy-route set until the route refresh worker takes it
  over. Startup records each resource on it as the resource is acquired, and a startup failure
  goes through the same `stop` as a normal shutdown:

  ```text
  stop(daemon):
      status.shutting_down = true
      close every registered Link              // wakes protocol readers
      supervisor.shutdown(deadline)            // cancel, join, abort stragglers; route
                                               // refresh drops the healthy-route set it owns
      if lifecycle hooks were activated: run pre_down, log a failure
      network.cleanup_until_complete()         // routes, nft tables, TUN
      drop the healthy-route set if no worker took it
  ```

  The previous `rollback()` and its call sites are deleted. Route refresh, lease expiry and
  ensure-request serving are named workers (`RouteRefresh`, `CircuitRuntime::expire_leases`,
  `circuit_reconciler::serve_ensure_requests`) rather than closures inside `up`.
- The ~1050-line control-handler closure becomes a `ControlHandler` with per-message-kind
  handlers. `control_handler::topology::TopologyExchange` owns the snapshot assembly, ACK and
  recovery state, and `control_handler::circuit` owns the OPEN, RENEW, CLOSE and CircuitBroken
  handlers. `SnapshotRecoveryReason` names the recovery codes; the wire values are unchanged.
- `LinkRegistry` owns Link registration. `insert` makes a Link current, closes the one it
  supersedes, and gives the new entry a fresh `TopologySyncSession`. `remove` removes a Link only
  while it is still current. The RFC-0016 readiness flags and Delta outbox move from
  `carrier::Link` into `TopologySyncSession`, so the carrier no longer holds topology state. The
  accept loop and the dialers share `link_lifecycle::establish_link`, and the control handler
  releases each Link exactly once.
- Loops that have no cleanup are registered with `DaemonSupervisor::spawn_until_cancelled` and
  stop at cancellation. Workers that do cleanup keep the cooperative token and the grace period.
- `send_control_retrying(link, message, &ControlRetry)` replaces three hand-written retry loops.
  Each former loop is now a named policy (`ADMISSION_RETRY`, `BROKEN_NOTICE_RETRY`,
  `TOPOLOGY_ACK_RETRY`):

  ```text
  send_control_retrying(link, message, policy):
      for attempt in 0..policy.attempts:
          result = send(message), bounded by policy.attempt_timeout
          if ok: return ok
          if last attempt or link closed or not policy.retryable(error): return error
          sleep(policy.backoff(attempt))
  ```

- `ResolutionView { config, directory, links, topology }` carries the destination-resolution
  inputs. It removes the daemon's only `too_many_arguments` allowance.

Declared behaviour changes:

- A startup failure follows the normal stop order: Links are closed and `shutting_down` is set.
  After a `post_up` failure, `pre_down` runs after the workers stop, and a `pre_down` failure is
  logged as a warning. A FakeIP bind failure now also drops the TUN.
- These loops stop at cancellation instead of waiting for the 250 ms abort, and no longer log an
  "ignored cancellation" warning:
  - the accept loop and the dialers;
  - the circuit reconciler and its OPEN workers;
  - status refresh and topology advertisements;
  - the per-Link physical workers.
- `release_link` runs exactly once per Link. The outbound early release and the dialer's second
  release are dropped.
- When a message and the reassembly deadline are ready together, the control handler takes the
  message first.
- Broken notices also retry a timeout that the carrier reports, and stop retrying once the Link
  is closed.
- Log text changes: "inbound QUIC link removed after close" becomes "QUIC link removed after
  close", and retry warnings show the error's `Display` text.

### 6. Transport

- `carrier/` is split by ownership into `handshake`, `endpoint`, `underlay`, `send`, `pmtu`,
  `fec_link` and `counters`.
- `LinkEndpoint` owns the Quinn endpoint together with its shared bare socket. `Link::new` is the
  only Link constructor. `ReceiveId` is released on drop, which fixes a leak on failed handshakes.
- Capacity state lives in the carrier variant that uses it. The bare PMTU search is a `PmtuState`
  machine driven by a small worker:

  ```text
  loop:
      target = state.next_target(), or wait PROBE_IDLE_WAIT and retry
      repeat up to PROBE_ATTEMPTS times:
          outcome = probe(target)                    // begin_attempt / end_attempt inside
          match state.record_attempt(target, outcome):   // may publish a capacity change
              Retry -> continue; Done -> stop; Teardown -> exit the worker
      sleep(state.finish_round(target, succeeded))   // cooldown before the next target
  ```

- `LinkCounters` replaces 26 separate atomics.
- `send::transmit` is the single datagram pipeline: budget check, RFC-0017 admission, seal, then
  one carrier write that re-checks the budget. `BareSendError` classifies socket failures once.
- `WindowEncoder::prepare` numbers a source symbol without touching the window, and
  `WindowEncoder::commit` adds it only after it has been sent. A failed send therefore no longer
  needs a cloned 64-symbol window:

  ```text
  with the encoder lock held:     // no await inside
      (source, prepared) = encoder.prepare(payload)
      send(source)?               // a failure leaves the window untouched
      repairs = encoder.commit(prepared)
      send each repair
  ```

  `FecLink` goes from seven mutexes to three documented ones.
- `ControlMessage::stream_class()` is the only mapping from a message to its stream class.

Declared behaviour changes:

- An errno-less `WouldBlock` from the bare socket is now local backpressure, not a protocol
  error, so a busy socket no longer stops the physical receiver.
- Bare Forward frames now get the same post-seal budget re-check as other payloads.

### 7. Dataplane

- `crate::packet` is the only packet-parsing layer:
  - `checksum::{of, transport, update}` provide the RFC 1071 sum, the pseudo-header sum and the
    RFC 1624 incremental update. Each caller chooses how a zero result is encoded.
  - `IpView { source, destination, transport }` is one parse of the IP header, including the only
    IPv6 extension-header walk (at most eight headers).
  - `Transport::ids` requires the full TCP, UDP or ICMP Echo header before it exposes identifiers,
    so every offset a rewrite touches is bounded at parse time. FakeIP and the return path keep
    their own policies on top of it.
- `SharedRoutes` publishes the route snapshot behind a synchronous lock that hands out `Arc`
  clones, so per-packet route lookup no longer awaits a tokio `RwLock`. `RouteSnapshot` holds
  `Arc<SecureRoute>`, and a queued packet clones that `Arc` instead of copying the binding's
  fields.
- `dataplane::transmit::Transmitter` splits the TUN transmit loop into named stages:

  ```text
  transmit(packet):
      if send_return(packet): done                  // exit side: tracked FakeIP reply
      if restore_direct_return(packet): return write_tun(packet)   // direct-fallback FakeIP reply
      outbound = classify(packet)?                  // destination and FakeIP hint
      match select_route(routes.load(), outbound):
          Secure(route) -> send_secure              // per-exit worker, or PTB / GSO split
          Direct        -> send_direct(tracked)
          none          -> send_direct(fallback)
  ```

  Only a stopped TUN ends the loop (`TunStopped`). Each per-exit sender worker keeps a single
  `CircuitSession` slot. Every lease commit creates a new circuit id and key and closes the
  previous lease's send gate first, so the worker never returns to an earlier session.
- The return-flow table sweeps expired flows on lookup at most once per second instead of on every
  packet; only a full table forces an extra sweep:

  ```text
  lookup(key, now):
      prune_if_due(now)                    // full sweep at most once per PRUNE_INTERVAL
      flow = reverse[key] if flow.expires > now
  track(flow, now):
      if table full: prune(now)            // capacity never counts expired flows
      remove any expired holder of the chosen id, then insert
  ```

  `ReturnCircuit { key, data, dns }` replaces three parallel maps.
- `dataplane::dns` gathers Circuit DNS (client, state, codecs, overlay and direct resolution, the
  exit-side `serve_query`). `crate::dns::upstream` owns upstream exchanges, the UDP socket pool,
  the TCP fallback and response validation. `dataplane::receive` replaces `circuit_open.rs`, and
  the lease tests move to `circuit::lease`.

Declared behaviour changes:

- FakeIP and the return path now follow up to eight IPv6 extension headers, as the other
  consumers did, instead of seven. An extension header that overruns the packet now yields no
  transport, so these two consumers also reject such truncated packets.
- The ICMP Packet Too Big limiter starts ready. Before, it could suppress PTBs for 200 ms after
  boot.
- When the last return flow expires, the return path's `active` fast-path flag is cleared only by
  an eligible lookup that runs a sweep, so a lookup within one second of the previous sweep leaves
  it set. Removing a Link or circuit still clears it at once. Lookup results are unchanged.
- The overlay DNS dispatcher loads the route snapshot when it dequeues a request, not when its
  task starts.

### 8. Platform backends

- `platform/mod.rs` is a facade over the `linux` or `macos` backend, selected at compile time.
  Unsupported targets fail with one `compile_error!`, and `PlatformError::Unsupported` is deleted.
- The Linux backend is split into `netlink`, `nft`, `firewall`, `healthy_set`, `conntrack`,
  `routes`, `tun` and `quicp`. `OwnedTables` owns the replace, commit and delete protocol from
  section 1, and shared rule helpers build every ruleset.
- One `NETLINK_NETFILTER` request/reply exchange with a bounds-checked reader serves both
  ctnetlink and the healthy-set queries. It replaces three receive loops and their unaligned reads.
- Raw sockets and the fake-TCP RST guard are RAII values. Route rollback failures are injected
  through one `Faults` value instead of `cfg(test)` parameters. Each backend keeps its own typed
  `UnderlayRoute`.

Declared behaviour changes:

- A macOS overlay route add that the kernel rejects with "not in table" now fails, instead of
  being recorded as owned.
- Error text: a missing TUN reports "TUN interface not found" on every path instead of a raw
  `ENODEV`, a failed macOS underlay route add includes the stderr of `route`, and healthy-set
  failures are labelled as nftables rather than rtnetlink errors.
- Every ruleset variant is pinned to the SHA-256 of its netlink transaction. The digests match
  the previous builders' output, except that the exit forward chains now state their accept
  policy explicitly. Accept is the kernel default, so the installed ruleset is unchanged.

### 9. Configuration model

- `config::raw` holds the YAML schema and converts a whole document into a `Config` once. In that
  step, carrier URLs, public keys and nft targets are parsed, and route selectors are resolved
  against one route-set registry. `Config::validate` then checks cross-field invariants.
- The parsed types are `Peer.public_key: VerifyingKey`, `Peer.endpoints: Vec<CarrierEndpoint>`
  and `listen: Option<ListenEndpoint>`.
- `Secret` holds key material and authenticators. Its `Debug` output is a placeholder.
- Each section has a single source of defaults. Unused `Serialize` implementations are deleted.

## Security and Compatibility Impact

Security:

- Keys and signatures are validated once at decode. No later `expect` runs on bytes an attacker
  sent.
- The bounded parser removes the FakeIP truncated-header panic, which used to poison the FakeIP
  mutex.
- The binding-teardown race that let a replayed OPEN resurrect a torn-down binding is closed.
- A failed nftables install now deletes a crashed predecessor's tables, best effort, instead of
  leaving their rules active while no rollback state owns them.
- Key material no longer reaches `Debug` output.

These invariants are unchanged:

- a node verifies a signed message before acting on it locally; a relay forwards an OpenAck
  unchanged for the source to verify (see Open Questions);
- `EgressPolicy::authorize` gates remote egress;
- relays stay opaque;
- tombstones and anti-replay behave as before.

Compatibility: none on the wire. Golden vectors pin every control message, OPEN, topology snapshot
and handshake frame, together with its signature transcript. Configuration YAML and metric labels
are unchanged. Status output differs only in the domain-route status rows of section 1. Apart from
the explicit accept policy noted in section 8, the installed nftables rulesets are byte-identical.
Error and log text are diagnostics (see Terminology) and may differ beyond the changes listed.

## Protocol and Data Format Impact

None.

## Test and Acceptance

- Golden wire vectors are added before the refactors they guard. The nftables transaction digests
  are added with the shared rule builders, after checking that each digest equals the previous
  builders' output apart from the explicit exit forward-chain policy of section 8.
- Characterization tests pin these behaviours before they are restructured:
  - configuration parsing;
  - circuit binding teardown;
  - daemon lifecycle hook ordering;
  - return-flow expiry.
- Each change passes:
  - `cargo fmt --check`;
  - clippy for macOS and Linux with `-D warnings`;
  - rustdoc with `-D warnings`;
  - the macOS test suite;
  - a CI-equivalent Linux run (Ubuntu 24.04, libnftnl 1.3.1), both unprivileged and privileged
    with `TINECT_RUN_NETFILTER_TESTS=1`.

## Migration Order

1. Divergent duplicates, so later refactors start from a single behaviour.
2. Crate topology, which exposes dead code and the shared fixtures.
3. Golden vectors, then typed identity.
4. Circuit state ownership.
5. Transport.
6. Configuration model.
7. Platform backends.
8. Daemon orchestration.
9. Dataplane.

Each step builds on the previous one and leaves the tree releasable.

## Implementation Record

| Section | Main locations |
|---|---|
| 1 | `src/packet.rs`, `src/carrier/underlay.rs`, `src/config/mod.rs`, `src/platform/linux/nft.rs` |
| 2 | `src/cli.rs`, `src/task.rs`, `src/test_support.rs`, `src/lib.rs` |
| 3 | `src/identity.rs`, `src/control.rs`, `src/wire.rs`, `src/carrier/handshake.rs` |
| 4 | `src/circuit.rs`, `src/circuit/lease.rs`, `src/daemon/runtime/circuit_runtime.rs` |
| 5 | `src/daemon/application.rs`, `src/daemon/control_handler/`, `src/daemon/runtime/link_registry.rs`, `src/daemon/topology_sync/session.rs` |
| 6 | `src/carrier/` |
| 7 | `src/packet.rs`, `src/dataplane/{transmit,receive,dns,route}.rs`, `src/return_path.rs`, `src/dns/upstream.rs` |
| 8 | `src/platform/{mod.rs,linux/,macos/}` |
| 9 | `src/config/{raw,validate,route,endpoint}.rs`, `src/secret.rs` |

## Open Questions

- Hello and HelloAck sign the same transcript with no role separator, and the Link handshake is
  not bound to the TLS session. Fixing either needs a versioned protocol change.
- A relay forwards an OpenAck without verifying its signature, and a failed forward aborts the
  relay binding. Only the authenticated next hop can trigger this, and the source still verifies
  the OpenAck, but verifying before forwarding would make the invariant hold on relays too.
- Hot-path allocations that remain:
  - the FakeIP route hint clones a domain string for every packet;
  - return and DNS-return encryption copy the frame while holding the table lock;
  - each queued circuit payload is a fresh `Vec`.
- Source-side circuit renewal wraps `send_control_retrying` in its own three-attempt admission
  loop, so a single renewal can send up to nine RENEW messages.
- `crates/tinect-fake-tcp` keeps its own checksum and IPv4 parser, because it is a separate,
  I/O-free crate.
