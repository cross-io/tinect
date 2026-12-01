#!/usr/bin/env bash
# Direct and two-relay Circuit fault injection. Faults terminate the real
# downstream process, replace Links, and exercise delayed/duplicated/lossy
# underlays while checking fresh Circuit establishment and sustained traffic.
set -euo pipefail

BIN="${BIN:-$PWD/target/release/tinect}"
WORK="${WORK:-$PWD/target/test-work/circuit-path-faults}"
TINECT_NS_PREFIX="${TINECT_NS_PREFIX:-tinect-circuit-path-faults}"
TINECT_TEST_TIMING_PROFILE="${TINECT_TEST_TIMING_PROFILE:-circuit-fast}"
REMOTE_RUST_LOG="${REMOTE_RUST_LOG:-tinect=debug}"
source "$PWD/tests/lib/remote.sh"

remote_init "$WORK"
trap 'remote_finish "$?"' EXIT
[[ -x "$BIN" ]] || { echo "build the release binary first" >&2; exit 1; }
sudo -n true
for node in a b c d; do remote_keygen "$node"; done
AK="$(remote_public_key a)"
BK="$(remote_public_key b)"
CK="$(remote_public_key c)"
DK="$(remote_public_key d)"

remote_namespace fault-a
remote_namespace fault-b
remote_namespace fault-c
remote_namespace fault-d
remote_veth fa fb fault-a fault-b 10.251.0.1/24 10.251.0.2/24
remote_veth fb2 fd fault-b fault-d 10.252.0.1/24 10.252.0.2/24
remote_veth fd2 fc fault-d fault-c 10.253.0.1/24 10.253.0.2/24
for ns in fault-b fault-d; do
  ns="$(remote_ns "$ns")"
  sudo -n ip netns exec "$ns" sysctl -qw net.ipv4.ip_forward=1
  sudo -n ip netns exec "$ns" sysctl -qw net.ipv6.conf.all.forwarding=1
done
# The direct scenario crosses the same L3 forwarding fixtures but no Tinect
# relay, so its single first hop is also the exit Link.
sudo -n ip netns exec "$(remote_ns fault-b)" ip route add 10.253.0.0/24 via 10.252.0.2 dev fb2
sudo -n ip netns exec "$(remote_ns fault-d)" ip route add 10.251.0.0/24 via 10.252.0.1 dev fd
sudo -n ip netns exec "$(remote_ns fault-a)" ip route add 10.253.0.0/24 via 10.251.0.2 dev fa
sudo -n ip netns exec "$(remote_ns fault-c)" ip route add 10.251.0.0/24 via 10.253.0.1 dev fc

namespace_pids_empty() {
  [[ -z "$(sudo -n ip netns pids "$1" 2>/dev/null || true)" ]]
}

stop_node() {
  local ns pid deadline
  ns="$(remote_ns "$1")"
  while read -r pid; do
    [[ -n "$pid" ]] && sudo -n kill -TERM "$pid" 2>/dev/null || true
  done < <(sudo -n ip netns pids "$ns" 2>/dev/null || true)
  deadline=$((SECONDS + 10))
  while ((SECONDS < deadline)); do
    [[ -z "$(sudo -n ip netns pids "$ns" 2>/dev/null || true)" ]] && break
    sleep 0.1
  done
  while read -r pid; do
    [[ -n "$pid" ]] && sudo -n kill -KILL "$pid" 2>/dev/null || true
  done < <(sudo -n ip netns pids "$ns" 2>/dev/null || true)
  remote_wait_deadline "all $ns tasks exited" 5 "namespace_pids_empty \"$ns\""
}

kill_and_restart_exit() {
  stop_node fault-c
  remote_start c fault-c
  remote_wait_tun fault-c tunc 100
}

write_direct_configs() {
  cat >"$WORK/a.yaml" <<EOF
id: a
identity_key_path: $WORK/a.key
listen: quic://10.251.0.1:4433
tun: {name: tinea, addresses: [10.69.0.1/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 10, reconnect_interval_secs: 1}
peers:
  c: {public_key: $CK, endpoints: [quic://10.253.0.2:4435], routes: [{ip_cidr: 10.69.0.2/32, priority: 100}], paths: [{path: [a, c]}]}
connect_to: [c]
EOF
  cat >"$WORK/c.yaml" <<EOF
id: c
identity_key_path: $WORK/c.key
listen: quic://10.253.0.2:4435
tun: {name: tunc, addresses: [10.69.0.2/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 10, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: [quic://10.251.0.1:4433], routes: [{ip_cidr: 10.69.0.1/32, priority: 100}], paths: [{path: [c, a]}]}
allowed_local_ports:
  - {allow: [icmp], for: [a]}
EOF
}

write_multihop_configs() {
  cat >"$WORK/a.yaml" <<EOF
id: a
identity_key_path: $WORK/a.key
listen: quic://10.251.0.1:4433
tun: {name: tinea, addresses: [10.69.0.1/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  b: {public_key: $BK, endpoints: [quic://10.251.0.2:4434], paths: [{path: [a, b]}]}
  d: {public_key: $DK, endpoints: []}
  c: {public_key: $CK, endpoints: [], routes: [{ip_cidr: 10.69.0.2/32, priority: 100}], paths: [{path: [a, b, d, c]}]}
connect_to: [b]
EOF
  cat >"$WORK/b.yaml" <<EOF
id: b
allow_transit: true
identity_key_path: $WORK/b.key
listen: quic://0.0.0.0:4434
tun: {name: tunb, addresses: [10.69.0.3/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: [quic://10.251.0.1:4433], paths: [{path: [b, a]}]}
  c: {public_key: $CK, endpoints: []}
  d: {public_key: $DK, endpoints: [quic://10.252.0.2:4436], paths: [{path: [b, d]}]}
connect_to: [d]
EOF
  cat >"$WORK/d.yaml" <<EOF
id: d
allow_transit: true
identity_key_path: $WORK/d.key
listen: quic://0.0.0.0:4436
tun: {name: tund, addresses: [10.69.0.4/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: []}
  b: {public_key: $BK, endpoints: [quic://10.252.0.1:4434], paths: [{path: [d, b]}]}
  c: {public_key: $CK, endpoints: [quic://10.253.0.2:4435], paths: [{path: [d, c]}]}
connect_to: [c]
EOF
  cat >"$WORK/c.yaml" <<EOF
id: c
identity_key_path: $WORK/c.key
listen: quic://10.253.0.2:4435
tun: {name: tunc, addresses: [10.69.0.2/32]}
link_health: {keepalive_secs: 1, idle_timeout_secs: 15, reconnect_interval_secs: 1}
peers:
  a: {public_key: $AK, endpoints: [], routes: [{ip_cidr: 10.69.0.1/32, priority: 100}], paths: [{path: [c, d, b, a]}]}
  b: {public_key: $BK, endpoints: []}
  d: {public_key: $DK, endpoints: [quic://10.253.0.1:4436], paths: [{path: [c, d]}]}
allowed_local_ports:
  - {allow: [icmp], for: [a]}
EOF
}

ack_count() { grep -c 'circuit OPEN acknowledged' "$WORK/a.log" || true; }
wait_new_ack() {
  local before="$1"
  remote_wait_deadline 'fresh Circuit acknowledgement after downstream failure' 45 \
    "((\$(ack_count) > $before))"
}

write_direct_configs
remote_start c fault-c
remote_start a fault-a
remote_wait_tun fault-a tinea
remote_wait_tun fault-c tunc
remote_expect_ping fault-a tinea 10.69.0.2
for attempt in 1 2; do
  before="$(ack_count)"
  kill_and_restart_exit
  wait_new_ack "$before"
  remote_expect_ping fault-a tinea 10.69.0.2
done
echo "direct Circuit downstream restart and Link replacement passed"
stop_node fault-a
stop_node fault-c

write_multihop_configs
remote_start c fault-c
remote_start d fault-d
remote_start b fault-b
remote_start a fault-a
for node in a b c d; do remote_assert_timing_profile "$node"; done
remote_expect_ping fault-a tinea 10.69.0.2
for attempt in 1 2 3; do
  before="$(ack_count)"
  kill_and_restart_exit
  wait_new_ack "$before"
  remote_expect_ping fault-a tinea 10.69.0.2
done
# Duplicate, loss, and delay on the downstream Link exercise recovery across
# repeated epochs; exact control-message replay/order is tested in unit tests.
NS_D="$(remote_ns fault-d)"
NS_C="$(remote_ns fault-c)"
sudo -n ip netns exec "$NS_D" tc qdisc replace dev fd2 root netem loss 20% delay 100ms 20ms duplicate 10%
sudo -n ip netns exec "$NS_C" tc qdisc replace dev fc root netem loss 20% delay 100ms 20ms duplicate 10%
before="$(ack_count)"
kill_and_restart_exit
wait_new_ack "$before"
remote_expect_ping fault-a tinea 10.69.0.2
sudo -n ip netns exec "$NS_D" tc qdisc del dev fd2 root
sudo -n ip netns exec "$NS_C" tc qdisc del dev fc root
remote_expect_ping fault-a tinea 10.69.0.2
active_path=$(sudo -n "$BIN" status --socket "$(remote_status_socket a)")
ACTIVE_PATH="$active_path" python3 -c '
import json, os
expected = ["a", "b", "d", "c"]
assert any(c.get("destination") == "c" and c.get("healthy")
           and c.get("active_path_names") == expected
           for c in json.loads(os.environ["ACTIVE_PATH"])["circuits"])
'
echo "two-relay restart, link replacement, loss, delay, and duplicate recovery passed"
