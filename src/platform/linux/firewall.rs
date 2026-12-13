//! Daemon-owned nftables rulesets: TUN input, Internet exit, and the direct
//! fallback prerouting and NAT tables.

use super::nft::{
    NftCtOriginalZoneSet, NftPayloadStore, commit_owned_tables, delete_nft_tables,
    replace_owned_tables,
};
use crate::config::{DirectConfig, TunConfig};
use crate::platform::{PlatformError, forwarding::require_ip_forwarding};
use ipnet::IpNet;
use std::ffi::CString;

pub struct TunInputFirewall {
    table_name: String,
}

pub struct DirectFirewall {
    table_name: Option<String>,
}

pub struct DirectNat {
    table_name: Option<String>,
}

pub struct ExitNetwork {
    table_name: String,
}

pub fn apply_tun_input_firewall(tun: &TunConfig) -> Result<TunInputFirewall, PlatformError> {
    let table_name = linux_tun_input_table_name(&tun.name);
    install_linux_tun_input_firewall(&tun.name, &table_name)?;
    Ok(TunInputFirewall { table_name })
}

pub fn cleanup_tun_input_firewall(state: &TunInputFirewall) -> Result<(), PlatformError> {
    delete_nft_tables(&state.table_name, &LINUX_PER_FAMILY_TABLES)
}

pub fn apply_direct_firewall(
    tun: &TunConfig,
    direct: Option<&DirectConfig>,
) -> Result<DirectFirewall, PlatformError> {
    let owned_table_name = linux_direct_table_name(&tun.name);
    // A process crash leaves nftables objects behind. The install replaces
    // this whole daemon-owned table instead of appending duplicate ordered
    // rules, which could make an old marker rule clear DSCP before a new loop
    // guard evaluates it.
    let table_name = match direct.and_then(|config| config.fwmark.map(|fwmark| (config, fwmark))) {
        Some((config, fwmark)) => {
            install_linux_direct_firewall(&tun.name, &owned_table_name, config.dscp, fwmark)?;
            Some(owned_table_name)
        }
        None => {
            let _ = delete_nft_tables(&owned_table_name, &[nftnl::ProtoFamily::Inet]);
            None
        }
    };
    Ok(DirectFirewall { table_name })
}

pub fn cleanup_direct_firewall(state: &DirectFirewall) -> Result<(), PlatformError> {
    state.table_name.as_deref().map_or(Ok(()), |table_name| {
        delete_nft_tables(table_name, &[nftnl::ProtoFamily::Inet])
    })
}

pub fn apply_direct_nat(
    tun: &TunConfig,
    direct: Option<&DirectConfig>,
    managed_routes: bool,
) -> Result<DirectNat, PlatformError> {
    let owned_table_name = linux_direct_nat_table_name(&tun.name);
    // See the firewall reconciliation above. The zone table is also replaced
    // so a crash/restart cannot accumulate duplicate zone and masquerade
    // rules.
    let table_name = match direct {
        Some(config) => {
            install_linux_direct_nat(
                tun,
                &owned_table_name,
                config.dscp,
                config.fwmark,
                config.conntrack_zone,
                managed_routes,
            )?;
            Some(owned_table_name)
        }
        None => {
            let _ = delete_nft_tables(&owned_table_name, &[nftnl::ProtoFamily::Inet]);
            None
        }
    };
    Ok(DirectNat { table_name })
}

pub fn cleanup_direct_nat(state: &DirectNat) -> Result<(), PlatformError> {
    state.table_name.as_deref().map_or(Ok(()), |table_name| {
        delete_nft_tables(table_name, &[nftnl::ProtoFamily::Inet])
    })
}

pub fn apply_exit_network(
    tun: &TunConfig,
    forwarded_exit: bool,
) -> Result<ExitNetwork, PlatformError> {
    if forwarded_exit {
        require_ip_forwarding(&["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"])?;
    }
    let table_name = linux_exit_table_name(&tun.name);
    install_linux_exit_firewall(tun, forwarded_exit, &table_name)?;
    Ok(ExitNetwork { table_name })
}

pub fn cleanup_exit_network(state: &ExitNetwork) -> Result<(), PlatformError> {
    delete_nft_tables(&state.table_name, &LINUX_PER_FAMILY_TABLES)
}

fn linux_owned_table_name(prefix: &str, tun_name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(tun_name.len() * 2);
    for byte in tun_name.bytes() {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    let suffix = if encoded.is_empty() { "tun" } else { &encoded };
    format!("{prefix}_{suffix}")
}

fn linux_exit_table_name(tun_name: &str) -> String {
    linux_owned_table_name("tinect_exit", tun_name)
}

fn linux_tun_input_table_name(tun_name: &str) -> String {
    linux_owned_table_name("tinect_input", tun_name)
}

fn linux_direct_table_name(tun_name: &str) -> String {
    linux_owned_table_name("tinect_direct", tun_name)
}

fn linux_direct_nat_table_name(tun_name: &str) -> String {
    linux_owned_table_name("tinect_direct_nat", tun_name)
}

/// The exit and TUN-input tables exist once per IP family under one name.
const LINUX_PER_FAMILY_TABLES: [nftnl::ProtoFamily; 2] =
    [nftnl::ProtoFamily::Ipv4, nftnl::ProtoFamily::Ipv6];

fn install_linux_direct_firewall(
    tun_name: &str,
    table_name: &str,
    dscp: u8,
    fwmark: u32,
) -> Result<(), PlatformError> {
    commit_owned_tables(
        table_name,
        &[nftnl::ProtoFamily::Inet],
        build_linux_direct_firewall(tun_name, table_name, dscp, fwmark),
    )
}

fn build_linux_direct_firewall(
    tun_name: &str,
    table_name: &str,
    dscp: u8,
    fwmark: u32,
) -> Result<nftnl::Batch, PlatformError> {
    use nftnl::{Batch, Chain, ChainType, Hook, MsgType, Policy, ProtoFamily, Rule, nft_expr};

    let tun_name = CString::new(tun_name)
        .map_err(|_| PlatformError::Command("TUN name contains a NUL byte".into()))?;
    let table_name = CString::new(table_name)
        .map_err(|_| PlatformError::Command("nft table name contains a NUL byte".into()))?;
    let mut batch = Batch::new();
    let [table] = replace_owned_tables(&mut batch, &table_name, [ProtoFamily::Inet]);
    let mut chain = Chain::new(c"prerouting", &table);
    chain.set_hook(Hook::PreRouting, -150);
    chain.set_type(ChainType::Filter);
    chain.set_policy(Policy::Accept);
    let mut forward = Chain::new(c"forward", &table);
    forward.set_hook(Hook::Forward, -150);
    forward.set_type(ChainType::Filter);
    forward.set_policy(Policy::Accept);
    let mut output = Chain::new(c"output", &table);
    output.set_hook(Hook::Out, -150);
    output.set_type(ChainType::Filter);
    output.set_policy(Policy::Accept);
    batch.add(&chain, MsgType::Add);

    // The mark is reserved by this feature. For every non-zero mark this
    // guard is deliberately first. A daemon reinjection always writes a fresh
    // skb whose mark is zero, and the prerouting rule clears DSCP before a
    // marked packet could be delivered back to the TUN fd, so a prerouting
    // check alone can never see the loop: the marked packet must be caught
    // after the routing decision, before it is transmitted back into this
    // TUN. The forward and output chains therefore drop any packet carrying
    // the reserved mark whose next hop is this TUN, whether it is being
    // forwarded or generated locally. Mark zero is the kernel default, so it
    // cannot distinguish an unmarked packet from one carrying the configured
    // mark; no safe kernel-side loop guard exists for that value without also
    // dropping ordinary unmarked TUN traffic.
    if fwmark != 0 {
        let mut loop_guard = Rule::new(&chain);
        loop_guard.add_expr(&nft_expr!(meta iifname));
        loop_guard.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
        loop_guard.add_expr(&nft_expr!(meta mark));
        loop_guard.add_expr(&nft_expr!(cmp == fwmark));
        loop_guard.add_expr(&nft_expr!(counter));
        loop_guard.add_expr(&nft_expr!(verdict drop));
        batch.add(&loop_guard, MsgType::Add);
        batch.add(&forward, MsgType::Add);
        add_linux_loop_guard_rule(&mut batch, &forward, tun_name.as_c_str(), fwmark);
        batch.add(&output, MsgType::Add);
        add_linux_loop_guard_rule(&mut batch, &output, tun_name.as_c_str(), fwmark);
    }

    let mut ipv4_rule = Rule::new(&chain);
    ipv4_rule.add_expr(&nft_expr!(meta iifname));
    ipv4_rule.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
    ipv4_rule.add_expr(&nft_expr!(meta nfproto));
    ipv4_rule.add_expr(&nft_expr!(cmp == 2_u8));
    // libnftnl's raw payload fields use byte offsets and lengths here, even
    // though the public enum names them as bit offsets. IPv4 DSCP/ECN is the
    // second byte of the network header.
    ipv4_rule.add_expr(&nft_expr!(payload_raw nh 1, 1));
    ipv4_rule.add_expr(&nft_expr!(bitwise mask 0xfc_u8, xor 0_u8));
    ipv4_rule.add_expr(&nft_expr!(cmp == (dscp << 2)));
    ipv4_rule.add_expr(&nft_expr!(counter));
    ipv4_rule.add_expr(&nft_expr!(immediate data fwmark));
    ipv4_rule.add_expr(&nft_expr!(meta mark set));
    ipv4_rule.add_expr(&nft_expr!(payload_raw nh 0, 2));
    ipv4_rule.add_expr(&nft_expr!(bitwise mask 0x03ff_u16, xor 0_u16));
    ipv4_rule.add_expr(&NftPayloadStore::network(0, 2, Some((1, 10))));
    batch.add(&ipv4_rule, MsgType::Add);

    let mut ipv6_rule = Rule::new(&chain);
    ipv6_rule.add_expr(&nft_expr!(meta iifname));
    ipv6_rule.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
    ipv6_rule.add_expr(&nft_expr!(meta nfproto));
    ipv6_rule.add_expr(&nft_expr!(cmp == 10_u8));
    ipv6_rule.add_expr(&nft_expr!(payload_raw nh 0, 2));
    ipv6_rule.add_expr(&nft_expr!(bitwise mask 0xc00f_u16, xor 0_u16));
    ipv6_rule.add_expr(&nft_expr!(cmp == ipv6_dscp_value(dscp)));
    ipv6_rule.add_expr(&nft_expr!(counter));
    ipv6_rule.add_expr(&nft_expr!(immediate data fwmark));
    ipv6_rule.add_expr(&nft_expr!(meta mark set));
    ipv6_rule.add_expr(&nft_expr!(payload_raw nh 0, 2));
    ipv6_rule.add_expr(&nft_expr!(bitwise mask 0x3ff0_u16, xor 0_u16));
    ipv6_rule.add_expr(&NftPayloadStore::network(0, 2, None));
    batch.add(&ipv6_rule, MsgType::Add);
    Ok(batch)
}

fn add_linux_loop_guard_rule(
    batch: &mut nftnl::Batch,
    chain: &nftnl::Chain,
    tun_name: &std::ffi::CStr,
    fwmark: u32,
) {
    use nftnl::{MsgType, Rule, nft_expr};

    let mut loop_guard = Rule::new(chain);
    loop_guard.add_expr(&nft_expr!(meta oifname));
    loop_guard.add_expr(&nft_expr!(cmp == tun_name));
    loop_guard.add_expr(&nft_expr!(meta mark));
    loop_guard.add_expr(&nft_expr!(cmp == fwmark));
    loop_guard.add_expr(&nft_expr!(counter));
    loop_guard.add_expr(&nft_expr!(verdict drop));
    batch.add(&loop_guard, MsgType::Add);
}

fn ipv6_dscp_value(dscp: u8) -> u16 {
    (u16::from(dscp & 0x03) << 14) | u16::from(dscp >> 2)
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
fn install_linux_direct_nat(
    tun: &TunConfig,
    table_name: &str,
    dscp: u8,
    fwmark: Option<u32>,
    conntrack_zone: u16,
    install_masquerade: bool,
) -> Result<(), PlatformError> {
    commit_owned_tables(
        table_name,
        &[nftnl::ProtoFamily::Inet],
        build_linux_direct_nat(
            tun,
            table_name,
            dscp,
            fwmark,
            conntrack_zone,
            install_masquerade,
        ),
    )
}

fn build_linux_direct_nat(
    tun: &TunConfig,
    table_name: &str,
    dscp: u8,
    fwmark: Option<u32>,
    conntrack_zone: u16,
    install_masquerade: bool,
) -> Result<nftnl::Batch, PlatformError> {
    use nftnl::{Batch, Chain, ChainType, Hook, MsgType, Policy, ProtoFamily, Rule, nft_expr};

    let tun_name = CString::new(tun.name.as_str())
        .map_err(|_| PlatformError::Command("TUN name contains a NUL byte".into()))?;
    let table_name = CString::new(table_name)
        .map_err(|_| PlatformError::Command("nft table name contains a NUL byte".into()))?;
    let mut batch = Batch::new();
    let [table] = replace_owned_tables(&mut batch, &table_name, [ProtoFamily::Inet]);
    let mut raw_prerouting = Chain::new(c"prerouting", &table);
    // Run before conventional raw chains as well as conntrack (-200), so a
    // reinjected packet cannot acquire a zone-zero entry first.
    raw_prerouting.set_hook(Hook::PreRouting, -310);
    raw_prerouting.set_type(ChainType::Filter);
    raw_prerouting.set_policy(Policy::Accept);
    batch.add(&raw_prerouting, MsgType::Add);

    let mut ipv4_zone = Rule::new(&raw_prerouting);
    ipv4_zone.add_expr(&nft_expr!(meta iifname));
    ipv4_zone.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
    ipv4_zone.add_expr(&nft_expr!(meta nfproto));
    ipv4_zone.add_expr(&nft_expr!(cmp == 2_u8));
    ipv4_zone.add_expr(&nft_expr!(payload_raw nh 1, 1));
    ipv4_zone.add_expr(&nft_expr!(bitwise mask 0xfc_u8, xor 0_u8));
    ipv4_zone.add_expr(&nft_expr!(cmp == dscp << 2));
    ipv4_zone.add_expr(&nft_expr!(immediate data conntrack_zone));
    ipv4_zone.add_expr(&NftCtOriginalZoneSet);
    batch.add(&ipv4_zone, MsgType::Add);

    let mut ipv6_zone = Rule::new(&raw_prerouting);
    ipv6_zone.add_expr(&nft_expr!(meta iifname));
    ipv6_zone.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
    ipv6_zone.add_expr(&nft_expr!(meta nfproto));
    ipv6_zone.add_expr(&nft_expr!(cmp == 10_u8));
    ipv6_zone.add_expr(&nft_expr!(payload_raw nh 0, 2));
    ipv6_zone.add_expr(&nft_expr!(bitwise mask 0xc00f_u16, xor 0_u16));
    ipv6_zone.add_expr(&nft_expr!(cmp == ipv6_dscp_value(dscp)));
    ipv6_zone.add_expr(&nft_expr!(immediate data conntrack_zone));
    ipv6_zone.add_expr(&NftCtOriginalZoneSet);
    batch.add(&ipv6_zone, MsgType::Add);

    if install_masquerade {
        let mut postrouting = Chain::new(c"postrouting", &table);
        postrouting.set_hook(Hook::PostRouting, 150);
        postrouting.set_type(ChainType::Nat);
        postrouting.set_policy(Policy::Accept);
        batch.add(&postrouting, MsgType::Add);
        if let Some(fwmark) = fwmark.filter(|&mark| mark != 0) {
            for nfproto in [2_u8, 10_u8] {
                let mut rule = Rule::new(&postrouting);
                rule.add_expr(&nft_expr!(meta nfproto));
                rule.add_expr(&nft_expr!(cmp == nfproto));
                rule.add_expr(&nft_expr!(meta mark));
                rule.add_expr(&nft_expr!(cmp == fwmark));
                rule.add_expr(&nft_expr!(meta oifname));
                rule.add_expr(&nft_expr!(cmp != tun_name.as_c_str()));
                rule.add_expr(&nft_expr!(masquerade));
                batch.add(&rule, MsgType::Add);
            }
        } else {
            for prefix in &tun.addresses {
                let mut rule = Rule::new(&postrouting);
                match prefix {
                    IpNet::V4(prefix) => {
                        rule.add_expr(&nft_expr!(meta nfproto));
                        rule.add_expr(&nft_expr!(cmp == 2_u8));
                        rule.add_expr(&nft_expr!(payload ipv4 saddr));
                        rule.add_expr(&nft_expr!(cmp == prefix.addr()));
                    }
                    IpNet::V6(prefix) => {
                        rule.add_expr(&nft_expr!(meta nfproto));
                        rule.add_expr(&nft_expr!(cmp == 10_u8));
                        rule.add_expr(&nft_expr!(payload ipv6 saddr));
                        rule.add_expr(&nft_expr!(cmp == prefix.addr()));
                    }
                }
                rule.add_expr(&nft_expr!(meta oifname));
                rule.add_expr(&nft_expr!(cmp != tun_name.as_c_str()));
                rule.add_expr(&nft_expr!(masquerade));
                batch.add(&rule, MsgType::Add);
            }
        }
    }
    Ok(batch)
}

fn install_linux_exit_firewall(
    tun: &TunConfig,
    forwarded_exit: bool,
    table_name: &str,
) -> Result<(), PlatformError> {
    commit_owned_tables(
        table_name,
        &LINUX_PER_FAMILY_TABLES,
        build_linux_exit_firewall(tun, forwarded_exit, table_name),
    )
}

fn build_linux_exit_firewall(
    tun: &TunConfig,
    forwarded_exit: bool,
    table_name: &str,
) -> Result<nftnl::Batch, PlatformError> {
    use nftnl::{Batch, Chain, ChainType, Hook, MsgType, Policy, Rule, nft_expr};

    let tun_name = CString::new(tun.name.as_str())
        .map_err(|_| PlatformError::Command("TUN name contains a NUL byte".into()))?;
    let table_name = CString::new(table_name)
        .map_err(|_| PlatformError::Command("nft table name contains a NUL byte".into()))?;
    let mut batch = Batch::new();
    let [ipv4, ipv6] = replace_owned_tables(&mut batch, &table_name, LINUX_PER_FAMILY_TABLES);

    let mut ipv4_forward = Chain::new(c"forward", &ipv4);
    ipv4_forward.set_hook(Hook::Forward, 0);
    ipv4_forward.set_type(ChainType::Filter);
    let mut ipv6_forward = Chain::new(c"forward", &ipv6);
    ipv6_forward.set_hook(Hook::Forward, 0);
    ipv6_forward.set_type(ChainType::Filter);
    batch.add(&ipv4_forward, MsgType::Add);
    batch.add(&ipv6_forward, MsgType::Add);

    let mut ipv4_nat = Chain::new(c"postrouting", &ipv4);
    ipv4_nat.set_hook(Hook::PostRouting, 100);
    ipv4_nat.set_type(ChainType::Nat);
    ipv4_nat.set_policy(Policy::Accept);
    let mut ipv6_nat = Chain::new(c"postrouting", &ipv6);
    ipv6_nat.set_hook(Hook::PostRouting, 100);
    ipv6_nat.set_type(ChainType::Nat);
    ipv6_nat.set_policy(Policy::Accept);
    batch.add(&ipv4_nat, MsgType::Add);
    batch.add(&ipv6_nat, MsgType::Add);

    if forwarded_exit {
        for chain in [&ipv4_forward, &ipv6_forward] {
            let mut rule = Rule::new(chain);
            rule.add_expr(&nft_expr!(meta iifname));
            rule.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
            rule.add_expr(&nft_expr!(meta oifname));
            rule.add_expr(&nft_expr!(cmp != tun_name.as_c_str()));
            rule.add_expr(&nft_expr!(verdict accept));
            batch.add(&rule, MsgType::Add);
        }
    }
    // Keep the ingress-interface rule for encrypted exit traffic.  Local
    // fallback packets are reinjected after route selection, so they no
    // longer have the TUN as their ingress interface; the source-prefix rules
    // below cover that second path.
    for chain in [&ipv4_nat, &ipv6_nat] {
        let mut rule = Rule::new(chain);
        rule.add_expr(&nft_expr!(meta iifname));
        rule.add_expr(&nft_expr!(cmp == tun_name.as_c_str()));
        rule.add_expr(&nft_expr!(meta oifname));
        rule.add_expr(&nft_expr!(cmp != tun_name.as_c_str()));
        rule.add_expr(&nft_expr!(masquerade));
        batch.add(&rule, MsgType::Add);
    }
    for prefix in &tun.addresses {
        let chain = if prefix.addr().is_ipv4() {
            &ipv4_nat
        } else {
            &ipv6_nat
        };
        // The configured TUN address is the common source for both encrypted
        // exits and raw local fallback packets.  Keep an exact-address rule in
        // addition to the prefix rule below: it avoids architecture-specific
        // netlink byte-order handling from making a host-prefix masquerade
        // miss.
        let mut exact_rule = Rule::new(chain);
        match prefix {
            IpNet::V4(prefix) => {
                exact_rule.add_expr(&nft_expr!(payload ipv4 saddr));
                exact_rule.add_expr(&nft_expr!(cmp == prefix.addr()));
            }
            IpNet::V6(prefix) => {
                exact_rule.add_expr(&nft_expr!(payload ipv6 saddr));
                exact_rule.add_expr(&nft_expr!(cmp == prefix.addr()));
            }
        }
        exact_rule.add_expr(&nft_expr!(meta oifname));
        exact_rule.add_expr(&nft_expr!(cmp != tun_name.as_c_str()));
        exact_rule.add_expr(&nft_expr!(masquerade));
        batch.add(&exact_rule, MsgType::Add);
        let mut rule = Rule::new(chain);
        match prefix {
            IpNet::V4(prefix) => {
                rule.add_expr(&nft_expr!(payload ipv4 saddr));
                rule.add_expr(&nft_expr!(
                    bitwise mask prefix.netmask(),
                    xor std::net::Ipv4Addr::UNSPECIFIED
                ));
                rule.add_expr(&nft_expr!(cmp == prefix.network()));
            }
            IpNet::V6(prefix) => {
                rule.add_expr(&nft_expr!(payload ipv6 saddr));
                rule.add_expr(&nft_expr!(
                    bitwise mask prefix.netmask(),
                    xor std::net::Ipv6Addr::UNSPECIFIED
                ));
                rule.add_expr(&nft_expr!(cmp == prefix.network()));
            }
        }
        rule.add_expr(&nft_expr!(meta oifname));
        rule.add_expr(&nft_expr!(cmp != tun_name.as_c_str()));
        rule.add_expr(&nft_expr!(masquerade));
        batch.add(&rule, MsgType::Add);
    }
    Ok(batch)
}

fn install_linux_tun_input_firewall(tun_name: &str, table_name: &str) -> Result<(), PlatformError> {
    commit_owned_tables(
        table_name,
        &LINUX_PER_FAMILY_TABLES,
        build_linux_tun_input_firewall(tun_name, table_name),
    )
}

fn build_linux_tun_input_firewall(
    tun_name: &str,
    table_name: &str,
) -> Result<nftnl::Batch, PlatformError> {
    use nftnl::{Batch, Chain, ChainType, Hook, MsgType, Policy, Rule, nft_expr};

    let tun_name_c = CString::new(tun_name)
        .map_err(|_| PlatformError::Command("TUN name contains a NUL byte".into()))?;
    let table_name = CString::new(table_name)
        .map_err(|_| PlatformError::Command("nft table name contains a NUL byte".into()))?;
    let mut batch = Batch::new();
    let [ipv4, ipv6] = replace_owned_tables(&mut batch, &table_name, LINUX_PER_FAMILY_TABLES);

    let mut ipv4_input = Chain::new(c"input", &ipv4);
    // Run before host-owned INPUT chains, so accepting the TUN packet here
    // cannot be undone by a later base chain. This replaces the former
    // textual `nft insert rule ... INPUT` path without inspecting host rules.
    ipv4_input.set_hook(Hook::In, -200);
    ipv4_input.set_type(ChainType::Filter);
    ipv4_input.set_policy(Policy::Accept);
    let mut ipv6_input = Chain::new(c"input", &ipv6);
    ipv6_input.set_hook(Hook::In, -200);
    ipv6_input.set_type(ChainType::Filter);
    ipv6_input.set_policy(Policy::Accept);
    batch.add(&ipv4_input, MsgType::Add);
    batch.add(&ipv6_input, MsgType::Add);

    for chain in [&ipv4_input, &ipv6_input] {
        let mut rule = Rule::new(chain);
        rule.add_expr(&nft_expr!(meta iifname));
        rule.add_expr(&nft_expr!(cmp == tun_name_c.as_c_str()));
        rule.add_expr(&nft_expr!(verdict accept));
        batch.add(&rule, MsgType::Add);
    }
    Ok(batch)
}

#[cfg_attr(coverage_nightly, coverage(off))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::{
        effective_uid,
        linux::nft::{assert_replaces_owned_tables, send_nft_batch},
        test_tun,
    };

    #[test]
    fn nft_table_names_are_isolated_per_tun() {
        assert_eq!(
            linux_tun_input_table_name("tinect0"),
            "tinect_input_74696e65637430"
        );
        assert_eq!(
            linux_exit_table_name("tinect0"),
            "tinect_exit_74696e65637430"
        );
        assert_ne!(
            linux_tun_input_table_name("tinect0"),
            linux_tun_input_table_name("tinect1")
        );
        assert_eq!(linux_exit_table_name(""), "tinect_exit_tun");
        assert_eq!(
            linux_direct_table_name("tinect0"),
            "tinect_direct_74696e65637430"
        );
        assert_eq!(
            linux_direct_nat_table_name("tinect0"),
            "tinect_direct_nat_74696e65637430"
        );
        assert_ne!(
            linux_direct_table_name("tinect0"),
            linux_direct_table_name("tinect1")
        );
        assert_ne!(
            linux_direct_nat_table_name("tinect0"),
            linux_direct_nat_table_name("tinect1")
        );
    }

    #[test]
    fn direct_without_fwmark_has_no_owned_firewall() {
        let state = apply_direct_firewall(
            &test_tun("tinect0", &["100.64.0.10/32"]),
            Some(&DirectConfig {
                fallback: true,
                dscp: 46,
                fwmark: None,
                conntrack_zone: 32123,
                routes: Vec::new(),
            }),
        )
        .unwrap();
        assert!(state.table_name.is_none());
        cleanup_direct_firewall(&state).unwrap();
    }

    #[test]
    fn direct_firewall_and_nat_without_config_own_no_tables() {
        let tun = test_tun("tinectcov0", &["100.64.0.10/32"]);
        let firewall = apply_direct_firewall(&tun, None).unwrap();
        assert!(firewall.table_name.is_none());
        cleanup_direct_firewall(&firewall).unwrap();
        let nat = apply_direct_nat(&tun, None, true).unwrap();
        assert!(nat.table_name.is_none());
        cleanup_direct_nat(&nat).unwrap();
    }

    #[test]
    fn nft_rule_builders_cover_mark_and_address_family_variants_without_kernel_io() {
        let tun = test_tun(
            "tinect0",
            &["100.64.0.10/32", "fd74:696e:6563:7400::10/128"],
        );
        for fwmark in [0, 0x100] {
            let _ = build_linux_direct_firewall(
                &tun.name,
                &linux_direct_table_name(&tun.name),
                46,
                fwmark,
            )
            .unwrap()
            .finalize();
        }
        for (fwmark, install_masquerade) in [(Some(0x100), true), (Some(0), true), (None, false)] {
            let _ = build_linux_direct_nat(
                &tun,
                &linux_direct_nat_table_name(&tun.name),
                46,
                fwmark,
                32123,
                install_masquerade,
            )
            .unwrap()
            .finalize();
        }
        for forwarded_exit in [false, true] {
            let _ =
                build_linux_exit_firewall(&tun, forwarded_exit, &linux_exit_table_name(&tun.name))
                    .unwrap()
                    .finalize();
        }
        let _ = build_linux_tun_input_firewall(&tun.name, &linux_tun_input_table_name(&tun.name))
            .unwrap()
            .finalize();
        assert_eq!(ipv6_dscp_value(0), 0);
        assert_eq!(ipv6_dscp_value(46), 0x800b);
    }

    #[test]
    fn direct_nat_builder_covers_source_address_masquerade_rules() {
        let tun = test_tun(
            "tinect0",
            &["100.64.0.10/32", "fd74:696e:6563:7400::10/128"],
        );
        let _ = build_linux_direct_nat(
            &tun,
            &linux_direct_nat_table_name(&tun.name),
            46,
            None,
            32123,
            true,
        )
        .unwrap()
        .finalize();
    }

    #[test]
    fn owned_nft_tables_are_replaced_atomically_inside_their_install_batch() {
        use nftnl::ProtoFamily::{Inet, Ipv4, Ipv6};

        let tun = test_tun("tinect0", &["100.64.0.10/32"]);
        assert_replaces_owned_tables(
            build_linux_exit_firewall(&tun, true, "exit").unwrap(),
            &[Ipv4, Ipv6],
        );
        assert_replaces_owned_tables(
            build_linux_tun_input_firewall(&tun.name, "input").unwrap(),
            &[Ipv4, Ipv6],
        );
        assert_replaces_owned_tables(
            build_linux_direct_firewall(&tun.name, "direct", 46, 0x100).unwrap(),
            &[Inet],
        );
        assert_replaces_owned_tables(
            build_linux_direct_nat(&tun, "nat", 46, Some(0x100), 32123, true).unwrap(),
            &[Inet],
        );
    }

    #[test]
    fn nft_rule_builders_reject_nul_names_before_allocation() {
        assert!(build_linux_direct_firewall("bad\0name", "table", 1, 1).is_err());
        assert!(build_linux_direct_firewall("tun", "bad\0table", 1, 1).is_err());
        assert!(
            build_linux_direct_nat(
                &test_tun("bad\0tun", &["100.64.0.10/32"]),
                "table",
                1,
                None,
                1,
                false,
            )
            .is_err()
        );
        assert!(
            build_linux_exit_firewall(&test_tun("tun", &["100.64.0.10/32"]), false, "bad\0table",)
                .is_err()
        );
        assert!(build_linux_tun_input_firewall("bad\0tun", "table").is_err());
        assert!(build_linux_tun_input_firewall("tun", "bad\0table").is_err());
    }

    #[test]
    fn firewall_wrappers_reject_nul_names_before_kernel_io() {
        assert!(install_linux_direct_firewall("tun", "bad\0table", 0, 0).is_err());
        let tun = test_tun("tun", &["100.64.0.1/32"]);
        assert!(install_linux_direct_nat(&tun, "bad\0table", 0, None, 1, false).is_err());
        assert!(install_linux_exit_firewall(&tun, false, "bad\0table").is_err());
        assert!(install_linux_tun_input_firewall("bad\0tun", "table").is_err());
        assert!(delete_nft_tables("bad\0table", &LINUX_PER_FAMILY_TABLES).is_err());

        let bad_tun = test_tun("bad\0tun", &["100.64.0.1/32"]);
        assert!(apply_tun_input_firewall(&bad_tun).is_err());
        assert!(apply_exit_network(&bad_tun, false).is_err());
        let bad_table = || "bad\0table".to_owned();
        assert!(
            cleanup_tun_input_firewall(&TunInputFirewall {
                table_name: bad_table()
            })
            .is_err()
        );
        assert!(
            cleanup_exit_network(&ExitNetwork {
                table_name: bad_table()
            })
            .is_err()
        );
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
        install_linux_exit_firewall(
            &test_tun("lo", &["127.0.0.1/8"]),
            true,
            &linux_exit_table_name("lo"),
        )
        .unwrap();
        cleanup_exit_network(&ExitNetwork {
            table_name: linux_exit_table_name("lo"),
        })
        .unwrap();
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
        assert!(direct_state.table_name.is_some());
        // Re-applying the same owned configuration, as a restart after a
        // crash does, replaces the table rather than failing or appending
        // duplicate rules; ownership cleanup still removes the whole table.
        let second_state =
            apply_direct_firewall(&test_tun("lo", &["127.0.0.1/8"]), Some(&direct_config)).unwrap();
        assert!(second_state.table_name.is_some());
        assert_eq!(direct_state.table_name, second_state.table_name);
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
        assert!(nat_state.table_name.is_some());
        cleanup_direct_nat(&nat_state).unwrap();

        // Without managed_routes the daemon still owns the directional-zone
        // table, but it leaves masquerade to the operator.
        let unmanaged =
            apply_direct_nat(&test_tun("lo", &["127.0.0.1/8"]), Some(&nat_config), false).unwrap();
        assert!(unmanaged.table_name.is_some());
        cleanup_direct_nat(&unmanaged).unwrap();
    }

    #[test]
    fn failed_owned_table_install_removes_a_crash_left_table() {
        let Some(_network_namespace) = crate::test_support::privileged_network_namespace() else {
            return;
        };
        let table_name = "tinect_failed_install";
        // A crashed predecessor left the daemon-owned table behind.
        let name = CString::new(table_name).unwrap();
        let mut batch = nftnl::Batch::new();
        batch.add(
            &nftnl::Table::new(name.as_c_str(), nftnl::ProtoFamily::Inet),
            nftnl::MsgType::Add,
        );
        send_nft_batch(batch.finalize()).unwrap();

        // The install fails before any rollback state exists, so it must
        // not leave the predecessor's rules in force.
        assert!(install_linux_direct_firewall("bad\0tun", table_name, 46, 7).is_err());
        assert!(delete_nft_tables(table_name, &[nftnl::ProtoFamily::Inet]).is_err());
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
