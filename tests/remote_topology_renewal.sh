#!/usr/bin/env bash
# A stable four-node topology must renew LSAs through every relay. Stable
# renewals must not wake the Circuit reconciler into issuing redundant OPENs.
set -euo pipefail

BIN="${BIN:-$PWD/target/release/tinect}"
WORK="${WORK:-$PWD/target/test-work/topology-renewal}"
TINECT_NS_PREFIX="${TINECT_NS_PREFIX:-tinect-topology-renewal}"
TINECT_TEST_TIMING_PROFILE="${TINECT_TEST_TIMING_PROFILE:-topology-fast}"
REMOTE_RUST_LOG="${REMOTE_RUST_LOG:-tinect=debug}"
source "$PWD/tests/lib/remote.sh"

remote_init "$WORK"
trap 'remote_finish "$?"' EXIT
[[ -x "$BIN" ]] || {
  echo "build with: cargo build --release --features integration-test-timing" >&2
  exit 1
}
[[ "$TINECT_TEST_TIMING_PROFILE" == "topology-fast" ]] || {
  echo "this scenario requires topology-fast timing" >&2
  exit 2
}
sudo -n true
for node in a b c d; do remote_keygen "$node"; done
AK="$(remote_public_key a)"
BK="$(remote_public_key b)"
CK="$(remote_public_key c)"
DK="$(remote_public_key d)"

remote_namespace topo-a
remote_namespace topo-b
remote_namespace topo-c
remote_namespace topo-d
remote_veth ta tb topo-a topo-b 10.212.0.1/24 10.212.0.2/24
remote_veth tb2 tc topo-b topo-c 10.213.0.1/24 10.213.0.2/24
remote_veth tc2 td topo-c topo-d 10.214.0.1/24 10.214.0.2/24

cat >"$WORK/a.yaml" <<EOF
id: a
identity_key_path: $WORK/a.key
listen: quic://10.212.0.1:4433
tun: {name: tuna, addresses: [10.68.0.1/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  b: {public_key: $BK, endpoints: [quic://10.212.0.2:4434], paths: [{path: [a, b]}]}
  c: {public_key: $CK, endpoints: []}
  d: {public_key: $DK, endpoints: [], routes: [{ip_cidr: 10.68.0.4/32, priority: 100}]}
path_policies:
  d: {max_hops: 3}
connect_to: [b]
EOF
cat >"$WORK/b.yaml" <<EOF
id: b
allow_transit: true
identity_key_path: $WORK/b.key
listen: quic://0.0.0.0:4434
tun: {name: tunb, addresses: [10.68.0.2/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: [quic://10.212.0.1:4433], paths: [{path: [b, a]}]}
  c: {public_key: $CK, endpoints: [quic://10.213.0.2:4435], paths: [{path: [b, c]}]}
  d: {public_key: $DK, endpoints: []}
connect_to: [c]
EOF
cat >"$WORK/c.yaml" <<EOF
id: c
allow_transit: true
identity_key_path: $WORK/c.key
listen: quic://0.0.0.0:4435
tun: {name: tunc, addresses: [10.68.0.3/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: []}
  b: {public_key: $BK, endpoints: [quic://10.213.0.1:4434], paths: [{path: [c, b]}]}
  d: {public_key: $DK, endpoints: [quic://10.214.0.2:4436], paths: [{path: [c, d]}]}
connect_to: [d]
EOF
cat >"$WORK/d.yaml" <<EOF
id: d
identity_key_path: $WORK/d.key
listen: quic://10.214.0.2:4436
tun: {name: tund, addresses: [10.68.0.4/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: [], routes: [{ip_cidr: 10.68.0.1/32, priority: 100}]}
  b: {public_key: $BK, endpoints: []}
  c: {public_key: $CK, endpoints: [quic://10.214.0.1:4435], paths: [{path: [d, c]}]}
allowed_local_ports:
  - {allow: [icmp], for: [a]}
EOF

remote_start d topo-d
remote_start c topo-c
remote_start b topo-b
remote_start a topo-a
for node in a b c d; do
  remote_assert_timing_profile "$node"
  remote_wait_tun "topo-$node" "tun$node" 400
done

active_circuit_path() {
  STATUS_JSON="$(sudo -n "$BIN" status --socket "$(remote_status_socket a)" 2>/dev/null)" python3 -c '
import json, os
expected = ["a", "b", "c", "d"]
raise SystemExit(not any(
    circuit.get("destination") == "d"
    and circuit.get("healthy")
    and circuit.get("active_path_names") == expected
    for circuit in json.loads(os.environ["STATUS_JSON"])["circuits"]
))
' 2>/dev/null
}

remote_wait_deadline 'healthy a-b-c-d automatic Circuit' 45 'active_circuit_path'
remote_expect_ping topo-a tuna 10.68.0.4
ack_count() {
  grep -c 'circuit OPEN acknowledged' "$WORK/a.log" || true
}
acks_before="$(ack_count)"
# Two full production TTLs are represented by twelve seconds in topology-fast.
# If A does not receive C and B renewals through their downstream relays, the
# path proof expires and active Circuit reconciliation tears this route down.
for _ in $(seq 1 7); do
  sleep 2
  active_circuit_path
  remote_expect_ping topo-a tuna 10.68.0.4
done
[[ "$(ack_count)" == "$acks_before" ]] || {
  echo "stable LSA renewals unexpectedly caused another Circuit OPEN" >&2
  exit 1
}
active_circuit_path
echo "four-node TTL renewal without redundant OPENs passed"
