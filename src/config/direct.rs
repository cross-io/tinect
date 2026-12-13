use super::PeerRoute;

#[derive(Debug, Clone)]
pub struct DirectConfig {
    /// Use local direct as the final candidate when all matching peer routes
    /// are unavailable.
    pub fallback: bool,
    /// DSCP marker written to packets before they are reinjected into TUN.
    pub dscp: u8,
    /// Optional packet mark assigned by the TUN prerouting nft chain.
    pub fwmark: Option<u32>,
    /// Conntrack zone reserved for the original direction of reinjected flows.
    pub conntrack_zone: u16,
    /// Local-direct candidates ranked alongside peer routes.
    pub routes: Vec<PeerRoute>,
}
