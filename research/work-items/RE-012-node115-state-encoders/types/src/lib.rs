use serde::Serialize;
use std::{net::Ipv4Addr, num::NonZeroU64};

#[derive(Serialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Serialize)]
pub struct Wei(pub u64);

#[derive(Serialize)]
pub struct Token(pub u64);

#[derive(Serialize)]
pub struct BucketGuard {
    pub last_bucket: u64,
    pub bucket_millis: NonZeroU64,
}

#[derive(Serialize)]
pub struct GasAuction {
    pub bucket_guard: BucketGuard,
    pub start_gas_wei: Wei,
    pub end_gas_wei: Option<Wei>,
    pub token: Token,
    pub initial_gas_to_last_auction_gas_ratio: NonZeroU64,
    pub min_gas: Wei,
}

#[derive(Serialize)]
pub struct GossipPriorityGasAuction {
    pub a: GasAuction,
    pub cw: Option<NodeIp>,
    pub pw: Option<NodeIp>,
}

#[derive(Serialize)]
pub struct GossipPriorityGasAuctions(pub Vec<GossipPriorityGasAuction>);

#[derive(Serialize)]
pub enum Side {
    B,
    A,
}

#[derive(Serialize)]
pub enum Sv {
    #[serde(rename = "s")]
    S,
    #[serde(rename = "v")]
    V,
}

#[derive(Serialize)]
pub struct SideRow {
    pub side: Side,
    pub other: Option<Side>,
    pub sv: Sv,
    pub more: Vec<Sv>,
    pub ip: NodeIp,
    pub ips: Vec<NodeIp>,
}

#[derive(Serialize)]
pub struct OtherAuction {
    pub bucket_guard: BucketGuard,
    pub start_gas_wei: Wei,
    pub end_gas_wei: Option<Wei>,
    pub token: Token,
    pub initial_gas_to_last_auction_gas_ratio: NonZeroU64,
    #[cfg_attr(feature = "same-key", serde(rename = "min_gas"))]
    pub floor_gas: Wei,
}

#[derive(Serialize)]
pub struct Priced {
    pub floor: Wei,
    pub reserve: Wei,
    pub last_gas: Wei,
}

#[derive(Serialize)]
pub struct DutchAuction {
    pub guard: BucketGuard,
    pub total: Wei,
    #[cfg_attr(feature = "same-key", serde(rename = "min_gas"))]
    pub max_gas: Wei,
}

#[derive(Serialize)]
pub struct Root {
    pub other: DutchAuction,
    pub priced: Priced,
    pub other_auction: OtherAuction,
    pub guards: Vec<BucketGuard>,
    pub wei: Option<Wei>,
    pub gpa: Option<GossipPriorityGasAuctions>,
    pub rows: Vec<SideRow>,
}
