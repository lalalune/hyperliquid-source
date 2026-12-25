//! Extra roots for the JSON harness: signature maps keyed by hash and digest, and four field variants of one auction record.
#![allow(non_snake_case, unused_imports)]
use super::*;
#[derive(De, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)] pub struct W<T>(pub T);
pub mod ga0_0_U { use super::*; use super::super::votes::*;
#[derive(De)] #[serde(deny_unknown_fields)] pub struct GasAuctionChangeParams { pub d: Option<std::num::NonZeroU64>, pub s: Option<u64>, pub i: Option<std::num::NonZeroU64>, pub m: u64 }
#[derive(De)] pub enum GasAuctionChange { D, E(GasAuctionChangeParams) }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum GossipPriorityGasAuctionChange { #[serde(rename = "D")] Disable, #[serde(rename = "E")] EnableAndRestart { n: Un<u64>, p: GasAuctionChangeParams } }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetGossipPriority { G(GossipPriorityGasAuctionChange), #[serde(rename = "P")] Params { g: Un<u64> } }
}
pub mod ga0_0_u { use super::*; use super::super::votes::*;
#[derive(De)] #[serde(deny_unknown_fields)] pub struct GasAuctionChangeParams { pub d: Option<std::num::NonZeroU64>, pub s: Option<u64>, pub i: Option<std::num::NonZeroU64>, pub m: u64 }
#[derive(De)] pub enum GasAuctionChange { D, E(GasAuctionChangeParams) }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum GossipPriorityGasAuctionChange { #[serde(rename = "D")] Disable, #[serde(rename = "E")] EnableAndRestart { n: u64, p: GasAuctionChangeParams } }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetGossipPriority { G(GossipPriorityGasAuctionChange), #[serde(rename = "P")] Params { g: Un<u64> } }
}
pub mod ga0_1_U { use super::*; use super::super::votes::*;
#[derive(De)] #[serde(deny_unknown_fields)] pub struct GasAuctionChangeParams { pub d: Option<std::num::NonZeroU64>, pub s: Option<u64>, pub i: Option<std::num::NonZeroU64>, pub m: u64 }
#[derive(De)] pub enum GasAuctionChange { D, E(W<GasAuctionChangeParams>) }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum GossipPriorityGasAuctionChange { #[serde(rename = "D")] Disable, #[serde(rename = "E")] EnableAndRestart { n: Un<u64>, p: W<GasAuctionChangeParams> } }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetGossipPriority { G(GossipPriorityGasAuctionChange), #[serde(rename = "P")] Params { g: Un<u64> } }
}
pub mod ga0_1_u { use super::*; use super::super::votes::*;
#[derive(De)] #[serde(deny_unknown_fields)] pub struct GasAuctionChangeParams { pub d: Option<std::num::NonZeroU64>, pub s: Option<u64>, pub i: Option<std::num::NonZeroU64>, pub m: u64 }
#[derive(De)] pub enum GasAuctionChange { D, E(W<GasAuctionChangeParams>) }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum GossipPriorityGasAuctionChange { #[serde(rename = "D")] Disable, #[serde(rename = "E")] EnableAndRestart { n: u64, p: W<GasAuctionChangeParams> } }
#[derive(De)] #[serde(deny_unknown_fields)] pub enum SetGossipPriority { G(GossipPriorityGasAuctionChange), #[serde(rename = "P")] Params { g: Un<u64> } }
}
pub fn run(b: &[u8]) {
    use_it::<UniqueKeyState<Hash32,Validator,CValidator,Signature>>(b);
    use_it::<(u8, UniqueKeyState<Hash32,Validator,CValidator,Signature>)>(b);
    use_it::<L1Map<User,UniqueKeyState<Hash32,Validator,CValidator,Signature>>>(b);
    use_it::<(u8, L1Map<User,UniqueKeyState<Hash32,Validator,CValidator,Signature>>)>(b);
    use_it::<ga0_0_U::GasAuctionChange>(b);
    use_it::<(u8, ga0_0_U::GasAuctionChange)>(b);
    use_it::<ga0_0_U::SetGossipPriority>(b);
    use_it::<(u8, ga0_0_U::SetGossipPriority)>(b);
    use_it::<ga0_0_u::GasAuctionChange>(b);
    use_it::<(u8, ga0_0_u::GasAuctionChange)>(b);
    use_it::<ga0_0_u::SetGossipPriority>(b);
    use_it::<(u8, ga0_0_u::SetGossipPriority)>(b);
    use_it::<ga0_1_U::GasAuctionChange>(b);
    use_it::<(u8, ga0_1_U::GasAuctionChange)>(b);
    use_it::<ga0_1_U::SetGossipPriority>(b);
    use_it::<(u8, ga0_1_U::SetGossipPriority)>(b);
    use_it::<ga0_1_u::GasAuctionChange>(b);
    use_it::<(u8, ga0_1_u::GasAuctionChange)>(b);
    use_it::<ga0_1_u::SetGossipPriority>(b);
    use_it::<(u8, ga0_1_u::SetGossipPriority)>(b);
}
