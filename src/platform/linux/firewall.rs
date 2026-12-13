//! Daemon-owned nftables rulesets: TUN input, Internet exit, and the direct
//! fallback prerouting and NAT tables.

use super::nft::{
    INET, IP_FAMILIES, IpFamily, NftCtOriginalZoneSet, NftPayloadStore, OwnedTables, RuleExt,
    add_base_chain, c_string, replace_owned_tables,
};
use crate::config::{DirectConfig, TunConfig};
use crate::platform::{PlatformError, forwarding::require_ip_forwarding};
use ipnet::IpNet;
use nftnl::expr::{CmpOp, Meta};
use nftnl::{Batch, Chain, ChainType, Hook, MsgType, Rule, nft_expr};
use std::ffi::CStr;

/// The TUN input exception, owned once per IP family.
pub type TunInputFirewall = OwnedTables;
/// The exit forwarding and masquerade rules, owned once per IP family.
pub type ExitNetwork = OwnedTables;
/// The direct fallback mark table, owned only with a configured fwmark.
pub type DirectFirewall = Option<OwnedTables>;
/// The direct fallback conntrack-zone and masquerade table.
pub type DirectNat = Option<OwnedTables>;

const TUN_INPUT_TABLE: &str = "tinect_input";
const EXIT_TABLE: &str = "tinect_exit";
const DIRECT_TABLE: &str = "tinect_direct";
const DIRECT_NAT_TABLE: &str = "tinect_direct_nat";

pub fn apply_tun_input_firewall(tun: &TunConfig) -> Result<TunInputFirewall, PlatformError> {
    let tables = OwnedTables::new(owned_table_name(TUN_INPUT_TABLE, &tun.name), &IP_FAMILIES);
    let batch = build_tun_input_firewall(tables.name(), &tun.name);
    tables.install(batch)
}

pub fn cleanup_tun_input_firewall(state: &TunInputFirewall) -> Result<(), PlatformError> {
    state.delete()
}

pub fn apply_direct_firewall(
    tun: &TunConfig,
    direct: Option<&DirectConfig>,
) -> Result<DirectFirewall, PlatformError> {
    let tables = OwnedTables::new(owned_table_name(DIRECT_TABLE, &tun.name), &INET);
    // A process crash leaves nftables objects behind. The install replaces
    // this whole daemon-owned table instead of appending duplicate ordered
    // rules, which could make an old marker rule clear DSCP before a new loop
    // guard evaluates it.
    match direct.and_then(|config| Some((config.dscp, config.fwmark?))) {
        Some((dscp, fwmark)) => {
            let batch = build_direct_firewall(tables.name(), &tun.name, dscp, fwmark);
            tables.install(batch).map(Some)
        }
        None => {
            let _ = tables.delete();
            Ok(None)
        }
    }
}

pub fn cleanup_direct_firewall(state: &DirectFirewall) -> Result<(), PlatformError> {
    state.as_ref().map_or(Ok(()), OwnedTables::delete)
}

pub fn apply_direct_nat(
    tun: &TunConfig,
    direct: Option<&DirectConfig>,
    managed_routes: bool,
) -> Result<DirectNat, PlatformError> {
    let tables = OwnedTables::new(owned_table_name(DIRECT_NAT_TABLE, &tun.name), &INET);
    // See the firewall reconciliation above. The zone table is also replaced
    // so a crash/restart cannot accumulate duplicate zone and masquerade
    // rules.
    match direct {
        Some(config) => {
            let batch = build_direct_nat(
                tables.name(),
                tun,
                config.dscp,
                config.fwmark,
                config.conntrack_zone,
                managed_routes,
            );
            tables.install(batch).map(Some)
        }
        None => {
            let _ = tables.delete();
            Ok(None)
        }
    }
}

pub fn cleanup_direct_nat(state: &DirectNat) -> Result<(), PlatformError> {
    state.as_ref().map_or(Ok(()), OwnedTables::delete)
}

pub fn apply_exit_network(
    tun: &TunConfig,
    forwarded_exit: bool,
) -> Result<ExitNetwork, PlatformError> {
    if forwarded_exit {
        require_ip_forwarding(&["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"])?;
    }
    let tables = OwnedTables::new(owned_table_name(EXIT_TABLE, &tun.name), &IP_FAMILIES);
    let batch = build_exit_firewall(tables.name(), tun, forwarded_exit);
    tables.install(batch)
}

pub fn cleanup_exit_network(state: &ExitNetwork) -> Result<(), PlatformError> {
    state.delete()
}

/// `<prefix>_<hex TUN name>`: unique per TUN and always a valid table name.
fn owned_table_name(prefix: &str, tun_name: &str) -> String {
    let suffix = if tun_name.is_empty() {
        "tun".to_owned()
    } else {
        tun_name.bytes().map(|byte| format!("{byte:02x}")).collect()
    };
    format!("{prefix}_{suffix}")
}

fn build_tun_input_firewall(table: &str, tun_name: &str) -> Result<Batch, PlatformError> {
    let tun = c_string(tun_name, "TUN name")?;
    replace_owned_tables(table, IP_FAMILIES, |batch, tables| {
        // Run before host-owned INPUT chains, so accepting the TUN packet here
        // cannot be undone by a later base chain. This replaces the former
        // textual `nft insert rule ... INPUT` path without inspecting host
        // rules.
        let chains = tables
            .each_ref()
            .map(|table| add_base_chain(batch, table, c"input", Hook::In, -200, ChainType::Filter));
        for chain in &chains {
            let rule = Rule::new(chain)
                .meta(Meta::IifName, CmpOp::Eq, tun.as_c_str())
                .with(&nft_expr!(verdict accept));
            batch.add(&rule, MsgType::Add);
        }
        Ok(())
    })
}

fn build_exit_firewall(
    table: &str,
    tun: &TunConfig,
    forwarded_exit: bool,
) -> Result<Batch, PlatformError> {
    let tun_name = c_string(&tun.name, "TUN name")?;
    let tun_name = tun_name.as_c_str();
    replace_owned_tables(table, IP_FAMILIES, |batch, tables| {
        let forward = tables.each_ref().map(|table| {
            add_base_chain(
                batch,
                table,
                c"forward",
                Hook::Forward,
                0,
                ChainType::Filter,
            )
        });
        let nat = tables.each_ref().map(|table| {
            add_base_chain(
                batch,
                table,
                c"postrouting",
                Hook::PostRouting,
                100,
                ChainType::Nat,
            )
        });
        if forwarded_exit {
            for chain in &forward {
                let rule = Rule::new(chain)
                    .meta(Meta::IifName, CmpOp::Eq, tun_name)
                    .meta(Meta::OifName, CmpOp::Neq, tun_name)
                    .with(&nft_expr!(verdict accept));
                batch.add(&rule, MsgType::Add);
            }
        }
        // Keep the ingress-interface rule for encrypted exit traffic.  Local
        // fallback packets are reinjected after route selection, so they no
        // longer have the TUN as their ingress interface; the source-prefix
        // rules below cover that second path.
        for chain in &nat {
            let rule = Rule::new(chain)
                .meta(Meta::IifName, CmpOp::Eq, tun_name)
                .masquerade_unless_into(tun_name);
            batch.add(&rule, MsgType::Add);
        }
        for prefix in &tun.addresses {
            let chain = match prefix {
                IpNet::V4(_) => &nat[0],
                IpNet::V6(_) => &nat[1],
            };
            // The configured TUN address is the common source for both
            // encrypted exits and raw local fallback packets.  Keep an
            // exact-address rule in addition to the prefix rule: it avoids
            // architecture-specific netlink byte-order handling from making a
            // host-prefix masquerade miss.
            let exact = Rule::new(chain)
                .source_is(prefix.addr())
                .masquerade_unless_into(tun_name);
            batch.add(&exact, MsgType::Add);
            let rule = Rule::new(chain)
                .source_in(*prefix)
                .masquerade_unless_into(tun_name);
            batch.add(&rule, MsgType::Add);
        }
        Ok(())
    })
}

fn build_direct_firewall(
    table: &str,
    tun_name: &str,
    dscp: u8,
    fwmark: u32,
) -> Result<Batch, PlatformError> {
    let tun = c_string(tun_name, "TUN name")?;
    let tun = tun.as_c_str();
    replace_owned_tables(table, INET, |batch, [table]| {
        let prerouting = add_base_chain(
            batch,
            table,
            c"prerouting",
            Hook::PreRouting,
            -150,
            ChainType::Filter,
        );

        // The mark is reserved by this feature. For every non-zero mark this
        // guard is deliberately first. A daemon reinjection always writes a
        // fresh skb whose mark is zero, and the prerouting rule clears DSCP
        // before a marked packet could be delivered back to the TUN fd, so a
        // prerouting check alone can never see the loop: the marked packet
        // must be caught after the routing decision, before it is transmitted
        // back into this TUN. The forward and output chains therefore drop
        // any packet carrying the reserved mark whose next hop is this TUN,
        // whether it is being forwarded or generated locally. Mark zero is
        // the kernel default, so it cannot distinguish an unmarked packet from
        // one carrying the configured mark; no safe kernel-side loop guard
        // exists for that value without also dropping ordinary unmarked TUN
        // traffic.
        if fwmark != 0 {
            batch.add(
                &loop_guard(&prerouting, Meta::IifName, tun, fwmark),
                MsgType::Add,
            );
            for (name, hook) in [(c"forward", Hook::Forward), (c"output", Hook::Out)] {
                let chain = add_base_chain(batch, table, name, hook, -150, ChainType::Filter);
                batch.add(
                    &loop_guard(&chain, Meta::OifName, tun, fwmark),
                    MsgType::Add,
                );
            }
        }

        // Mark the reinjected packet and clear its DSCP, so neither the
        // marker nor a later pass matches it again.
        for family in IpFamily::ALL {
            let (dscp_mask, checksum) = match family {
                // IPv4 header checksum, updated incrementally.
                IpFamily::V4 => (0x03ff_u16, Some((libc::NFT_PAYLOAD_CSUM_INET as u32, 10))),
                IpFamily::V6 => (0x3ff0_u16, None),
            };
            let rule = match_reinjected(Rule::new(&prerouting), tun, family, dscp)
                .with(&nft_expr!(counter))
                .with(&nft_expr!(immediate data fwmark))
                .with(&nft_expr!(meta mark set))
                .with(&nft_expr!(payload_raw nh 0, 2))
                .with(&nft_expr!(bitwise mask dscp_mask, xor 0_u16))
                .with(&NftPayloadStore {
                    offset: 0,
                    length: 2,
                    checksum,
                });
            batch.add(&rule, MsgType::Add);
        }
        Ok(())
    })
}

/// Owned NAT plumbing for reinjected fallback packets.
///
/// A fallback packet crosses the kernel stack twice with the same tuple.  The
/// data plane deletes the first-pass zone-zero entry through ctnetlink before
/// reinjection, and the raw rule below places the reinjected original
/// direction in a dedicated zone.  Replies deliberately retain zone zero, so
/// they can find the NAT entry without requiring an ingress-interface rule.
///
/// The POSTROUTING chain runs at priority 150, after the conventional srcnat
/// chains, so an operator's own SNAT/masquerade rules are evaluated first and
/// this only acts as a fallback for packets they chose not to handle. With a
/// non-zero fwmark the reinjected packet is identified by that mark;
/// otherwise it keeps the configured TUN source address (or the node-local
/// FakeIP source anchor), which ordinary underlay traffic never has.
fn build_direct_nat(
    table: &str,
    tun: &TunConfig,
    dscp: u8,
    fwmark: Option<u32>,
    conntrack_zone: u16,
    install_masquerade: bool,
) -> Result<Batch, PlatformError> {
    let tun_name = c_string(&tun.name, "TUN name")?;
    let tun_name = tun_name.as_c_str();
    replace_owned_tables(table, INET, |batch, [table]| {
        // Run before conventional raw chains as well as conntrack (-200), so
        // a reinjected packet cannot acquire a zone-zero entry first.
        let raw_prerouting = add_base_chain(
            batch,
            table,
            c"prerouting",
            Hook::PreRouting,
            -310,
            ChainType::Filter,
        );
        for family in IpFamily::ALL {
            let rule = match_reinjected(Rule::new(&raw_prerouting), tun_name, family, dscp)
                .with(&nft_expr!(immediate data conntrack_zone))
                .with(&NftCtOriginalZoneSet);
            batch.add(&rule, MsgType::Add);
        }
        if !install_masquerade {
            return Ok(());
        }
        let postrouting = add_base_chain(
            batch,
            table,
            c"postrouting",
            Hook::PostRouting,
            150,
            ChainType::Nat,
        );
        let fallback_rule = |family: IpFamily| {
            Rule::new(&postrouting).meta(Meta::NfProto, CmpOp::Eq, family.nfproto())
        };
        match fwmark.filter(|&mark| mark != 0) {
            Some(fwmark) => {
                for family in IpFamily::ALL {
                    let rule = fallback_rule(family)
                        .meta(Meta::Mark { set: false }, CmpOp::Eq, fwmark)
                        .masquerade_unless_into(tun_name);
                    batch.add(&rule, MsgType::Add);
                }
            }
            None => {
                for prefix in &tun.addresses {
                    let rule = fallback_rule(IpFamily::of(prefix.addr()))
                        .source_is(prefix.addr())
                        .masquerade_unless_into(tun_name);
                    batch.add(&rule, MsgType::Add);
                }
            }
        }
        Ok(())
    })
}

/// Drops a packet carrying the reserved `fwmark` on `interface == tun`.
fn loop_guard<'a>(chain: &'a Chain, interface: Meta, tun: &CStr, fwmark: u32) -> Rule<'a> {
    Rule::new(chain)
        .meta(interface, CmpOp::Eq, tun)
        .meta(Meta::Mark { set: false }, CmpOp::Eq, fwmark)
        .with(&nft_expr!(counter))
        .with(&nft_expr!(verdict drop))
}

/// Extends `rule` to match a `family` packet entering from `tun` whose DSCP
/// is `dscp`: the marker the data plane sets on reinjected fallback packets.
fn match_reinjected<'a>(rule: Rule<'a>, tun: &CStr, family: IpFamily, dscp: u8) -> Rule<'a> {
    let rule =
        rule.meta(Meta::IifName, CmpOp::Eq, tun)
            .meta(Meta::NfProto, CmpOp::Eq, family.nfproto());
    // libnftnl's raw payload fields use byte offsets and lengths here, even
    // though the public enum names them as bit offsets. IPv4 DSCP is the top
    // of the second header byte; IPv6 DSCP straddles the first two.
    match family {
        IpFamily::V4 => rule
            .with(&nft_expr!(payload_raw nh 1, 1))
            .with(&nft_expr!(bitwise mask 0xfc_u8, xor 0_u8))
            .with(&nft_expr!(cmp == dscp << 2)),
        IpFamily::V6 => rule
            .with(&nft_expr!(payload_raw nh 0, 2))
            .with(&nft_expr!(bitwise mask 0xc00f_u16, xor 0_u16))
            .with(&nft_expr!(cmp == ipv6_dscp_value(dscp))),
    }
}

/// The first two IPv6 header bytes, in native order, with only `dscp` set.
fn ipv6_dscp_value(dscp: u8) -> u16 {
    (u16::from(dscp & 0x03) << 14) | u16::from(dscp >> 2)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{
        effective_uid,
        linux::nft::{
            assert_replaces_owned_tables, batch_digest, delete_nft_tables, send_nft_batch,
        },
        test_tun,
    };

    fn tun() -> TunConfig {
        test_tun(
            "tinect0",
            &[
                "100.64.0.10/32",
                "fd74:696e:6563:7400::10/128",
                "10.1.0.0/16",
            ],
        )
    }

    fn table(prefix: &str) -> String {
        owned_table_name(prefix, &tun().name)
    }

    fn digest(batch: Result<Batch, PlatformError>) -> String {
        batch_digest(batch.unwrap())
    }

    #[test]
    fn owned_table_names_are_isolated_per_tun() {
        assert_eq!(
            owned_table_name(TUN_INPUT_TABLE, "tinect0"),
            "tinect_input_74696e65637430"
        );
        assert_eq!(
            owned_table_name(EXIT_TABLE, "tinect0"),
            "tinect_exit_74696e65637430"
        );
        assert_eq!(owned_table_name(EXIT_TABLE, ""), "tinect_exit_tun");
        assert_eq!(
            owned_table_name(DIRECT_TABLE, "tinect0"),
            "tinect_direct_74696e65637430"
        );
        assert_eq!(
            owned_table_name(DIRECT_NAT_TABLE, "tinect0"),
            "tinect_direct_nat_74696e65637430"
        );
        assert_ne!(
            owned_table_name(DIRECT_TABLE, "tinect0"),
            owned_table_name(DIRECT_TABLE, "tinect1")
        );
    }

    /// Pins every ruleset variant to the exact bytes of its install
    /// transaction, so a builder change cannot silently alter a table,
    /// chain, rule, or expression the kernel receives. A deliberate ruleset
    /// change must update these digests.
    #[test]
    fn rulesets_are_pinned_to_their_netlink_transactions() {
        let tun = tun();
        let mut actual = vec![digest(build_tun_input_firewall(
            &table(TUN_INPUT_TABLE),
            &tun.name,
        ))];
        for forwarded_exit in [true, false] {
            actual.push(digest(build_exit_firewall(
                &table(EXIT_TABLE),
                &tun,
                forwarded_exit,
            )));
        }
        for (dscp, fwmark) in [(46, 0x100), (46, 0), (0, 7), (63, u32::MAX)] {
            actual.push(digest(build_direct_firewall(
                &table(DIRECT_TABLE),
                &tun.name,
                dscp,
                fwmark,
            )));
        }
        for (fwmark, masquerade) in [
            (Some(0x100), true),
            (Some(0), true),
            (None, true),
            (None, false),
        ] {
            actual.push(digest(build_direct_nat(
                &table(DIRECT_NAT_TABLE),
                &tun,
                46,
                fwmark,
                32123,
                masquerade,
            )));
        }
        assert_eq!(
            actual,
            [
                "c4309c976a6d94bed79452eafc055621856a644b783c968de0b709e626135125",
                "5e57874d4d1824103e3ceec0a9d51d2c9af4ec08fcf5acfaa41ec19a4ebdfabb",
                "87abfff9c5d1633eacd1728f1b2775e7012e52eaa1e5ec7b23ae33aba4dce25b",
                "0cb71fb947bfe75935e6c521b97ab66a18a519b9fa86b463672c87d9fa59cb7e",
                "d0b5bf7bace2d6851440af45082df7d523798edd765e168918f5d9fa37362f48",
                "ff9509c243a17590c39725a149d7e860732394e1e73ea2ffaf78357ccf0bae58",
                "d0894fbe6029a7b950b0b4674018000fa2cd9ebaf08fd2d73d34bb3561a55d84",
                "a290c0d4b50d33b0f7216790aa2ca6f6c94f60d9dce4211e8beb9267eb1fb62e",
                "aef1daa0f3b3b90c5d606413eb321d1d5ba059cd89aea2ae4be1118b36a56616",
                "aef1daa0f3b3b90c5d606413eb321d1d5ba059cd89aea2ae4be1118b36a56616",
                "1a0f820b2c987f31219f850bd5412e15dcf7afbf0ac56613790c86ca8867fdd2",
            ]
        );
        assert_eq!(ipv6_dscp_value(46), 0x800b);
    }

    #[test]
    fn owned_nft_tables_are_replaced_atomically_inside_their_install_batch() {
        let tun = tun();
        assert_replaces_owned_tables(
            build_exit_firewall("exit", &tun, true).unwrap(),
            &IP_FAMILIES,
        );
        assert_replaces_owned_tables(
            build_tun_input_firewall("input", &tun.name).unwrap(),
            &IP_FAMILIES,
        );
        assert_replaces_owned_tables(
            build_direct_firewall("direct", &tun.name, 46, 0x100).unwrap(),
            &INET,
        );
        assert_replaces_owned_tables(
            build_direct_nat("nat", &tun, 46, Some(0x100), 32123, true).unwrap(),
            &INET,
        );
    }

    #[test]
    fn rulesets_reject_nul_names_before_kernel_io() {
        let tun = tun();
        let bad_tun = test_tun("bad\0tun", &["100.64.0.1/32"]);
        assert!(build_tun_input_firewall("table", &bad_tun.name).is_err());
        assert!(build_tun_input_firewall("bad\0table", &tun.name).is_err());
        assert!(build_exit_firewall("table", &bad_tun, true).is_err());
        assert!(build_exit_firewall("bad\0table", &tun, true).is_err());
        assert!(build_direct_firewall("table", &bad_tun.name, 1, 1).is_err());
        assert!(build_direct_firewall("bad\0table", &tun.name, 1, 1).is_err());
        assert!(build_direct_nat("table", &bad_tun, 1, None, 1, true).is_err());
        assert!(build_direct_nat("bad\0table", &tun, 1, None, 1, true).is_err());

        assert!(apply_tun_input_firewall(&bad_tun).is_err());
        assert!(apply_exit_network(&bad_tun, false).is_err());
        let bad_table = OwnedTables::new("bad\0table".into(), &IP_FAMILIES);
        assert!(cleanup_tun_input_firewall(&bad_table).is_err());
        assert!(delete_nft_tables("bad\0table", &INET).is_err());
    }

    #[test]
    fn direct_rulesets_without_their_config_own_no_tables() {
        let tun = tun();
        let unmarked = DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: None,
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        for direct in [None, Some(&unmarked)] {
            let firewall = apply_direct_firewall(&tun, direct).unwrap();
            assert!(firewall.is_none());
            cleanup_direct_firewall(&firewall).unwrap();
        }
        let nat = apply_direct_nat(&tun, None, true).unwrap();
        assert!(nat.is_none());
        cleanup_direct_nat(&nat).unwrap();
    }

    #[test]
    fn direct_firewall_and_nat_install_fail_without_netlink_privileges() {
        if effective_uid() == 0 {
            return;
        }
        let tun = test_tun("tinectcov0", &["100.64.0.10/32"]);
        let direct = DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        // An environment with CAP_NET_ADMIN but a non-root euid would still
        // install the owned tables; remove them again immediately in that
        // case instead of failing the test.
        match apply_direct_firewall(&tun, Some(&direct)) {
            Ok(state) => cleanup_direct_firewall(&state).unwrap(),
            Err(error) => assert!(matches!(error, PlatformError::Command(_))),
        }
        match apply_direct_nat(&tun, Some(&direct), true) {
            Ok(state) => cleanup_direct_nat(&state).unwrap(),
            Err(error) => assert!(matches!(error, PlatformError::Command(_))),
        }
    }

    #[test]
    fn apply_exit_network_installs_and_cleans_owned_tables() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let tun = test_tun("tinectcovexit", &["100.64.0.10/32", "fd74::10/128"]);
        let state = apply_exit_network(&tun, false).unwrap();
        cleanup_exit_network(&state).unwrap();

        // The forwarded-exit preflight reads per-namespace sysctls; enable them
        // only inside the isolated namespace so the host is untouched.
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
        std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
        let forwarding_state = apply_exit_network(&tun, true).unwrap();
        cleanup_exit_network(&forwarding_state).unwrap();
    }

    /// Opt-in because it needs CAP_NET_ADMIN. Run inside an isolated network
    /// namespace; the transaction itself must receive kernel ACKs for every
    /// table, chain and rule before this test can succeed.
    #[test]
    fn nftnl_exit_firewall_transaction_is_accepted_by_kernel() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let tables = OwnedTables::new(owned_table_name(EXIT_TABLE, "lo"), &IP_FAMILIES);
        let batch = build_exit_firewall(tables.name(), &test_tun("lo", &["127.0.0.1/8"]), true);
        cleanup_exit_network(&tables.install(batch).unwrap()).unwrap();
        let state = apply_tun_input_firewall(&test_tun("lo", &["127.0.0.1/8"])).unwrap();
        cleanup_tun_input_firewall(&state).unwrap();

        let direct_config = DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        let direct_state =
            apply_direct_firewall(&test_tun("lo", &["127.0.0.1/8"]), Some(&direct_config)).unwrap();
        assert!(direct_state.is_some());
        // Re-applying the same owned configuration, as a restart after a
        // crash does, replaces the table rather than failing or appending
        // duplicate rules; ownership cleanup still removes the whole table.
        let second_state =
            apply_direct_firewall(&test_tun("lo", &["127.0.0.1/8"]), Some(&direct_config)).unwrap();
        assert_eq!(
            direct_state.as_ref().map(OwnedTables::name),
            second_state.as_ref().map(OwnedTables::name)
        );
        cleanup_direct_firewall(&direct_state).unwrap();

        let zero_config = DirectConfig {
            fallback: true,
            dscp: 0,
            fwmark: Some(0),
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        let zero_state =
            apply_direct_firewall(&test_tun("lo", &["127.0.0.1/8"]), Some(&zero_config)).unwrap();
        cleanup_direct_firewall(&zero_state).unwrap();

        let nat_config = DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        let nat_state =
            apply_direct_nat(&test_tun("lo", &["127.0.0.1/8"]), Some(&nat_config), true).unwrap();
        assert!(nat_state.is_some());
        cleanup_direct_nat(&nat_state).unwrap();

        // Without managed_routes the daemon still owns the directional-zone
        // table, but it leaves masquerade to the operator.
        let unmanaged =
            apply_direct_nat(&test_tun("lo", &["127.0.0.1/8"]), Some(&nat_config), false).unwrap();
        assert!(unmanaged.is_some());
        cleanup_direct_nat(&unmanaged).unwrap();
    }

    #[test]
    fn failed_owned_table_install_removes_a_crash_left_table() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let table_name = "tinect_failed_install";
        // A crashed predecessor left the daemon-owned table behind.
        let mut batch = Batch::new();
        batch.add(
            &nftnl::Table::new(c"tinect_failed_install", nftnl::ProtoFamily::Inet),
            MsgType::Add,
        );
        send_nft_batch(batch.finalize()).unwrap();

        // The install fails before any rollback state exists, so it must
        // not leave the predecessor's rules in force.
        let tables = OwnedTables::new(table_name.into(), &INET);
        let batch = build_direct_firewall(table_name, "bad\0tun", 46, 7);
        assert!(tables.install(batch).is_err());
        assert!(delete_nft_tables(table_name, &INET).is_err());
    }

    #[test]
    fn direct_firewall_and_nat_propagate_builder_rejection() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        // A NUL in the TUN name makes the nft batch builders reject the
        // install; apply must propagate that instead of ignoring it.
        let tun = test_tun("bad\0tun", &["100.64.0.10/32"]);
        let direct = DirectConfig {
            fallback: true,
            dscp: 46,
            fwmark: Some(0x100),
            conntrack_zone: 32123,
            routes: Vec::new(),
        };
        assert!(apply_direct_firewall(&tun, Some(&direct)).is_err());
        assert!(apply_direct_nat(&tun, Some(&direct), true).is_err());
    }
}
