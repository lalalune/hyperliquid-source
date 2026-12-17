#![forbid(unsafe_code)]
use node115_alt_trading_action_serialize as wire;
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub mod arms {
    use serde::Serialize;
    #[derive(Serialize)]
    pub struct Text(pub String);
    // Extra users keep the optional field writer generic. Not a node schema.
    #[derive(Serialize)]
    pub struct Other {
        pub time0: Option<u64>,
        pub time1: Option<u64>,
        pub time2: Option<u64>,
        pub time3: Option<u64>,
        pub time4: Option<u64>,
        #[cfg(not(fewer))]
        pub time5: Option<u64>,
    }
    #[derive(Serialize)]
    pub struct Nonce(pub u64);

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct CreateVaultAction {
        pub name: Text,
        pub description: Text,
        pub initial_usd: super::wire::types::Units,
        pub nonce: Nonce,
        #[serde(skip_serializing_if = "Option::is_none")]
        pub max_usdc_fee: Option<u64>,
    }

    #[derive(Serialize)]
    pub struct DecimalString(pub String);
    #[derive(Serialize)]
    pub struct Asset(pub u32);
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub enum RetracementWire {
        Pct(Text),
        #[cfg(not(shared))]
        Px(DecimalString),
        #[cfg(shared)]
        Px(Text),
    }
    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub struct TrailingStopOrderAction {
        pub asset: Asset,
        pub is_buy: bool,
        pub sz: Text,
        pub reduce_only: bool,
        pub retracement: RetracementWire,
        pub activation_px: Option<Text>,
    }
}
#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    #[serde(rename = "trailingStop")]
    TrailingStopOrder(arms::TrailingStopOrderAction),
    SetReferrer(wire::payloads::SetReferrerAction),
    CreateSubAccount(wire::payloads::CreateSubAccountAction),
    SetDisplayName(wire::payloads::SetDisplayNameAction),
    RegisterReferrer(wire::payloads::RegisterReferrerAction),
    ScheduleCancel(wire::payloads::ScheduleCancelAction),
    Other(arms::Other),
    CreateVault(arms::CreateVaultAction),
    CancelByCloid(wire::payloads::CancelByCloidAction),
    Liquidate(wire::payloads::LiquidateAction),
}
#[inline(never)]
pub fn encode_named(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec_named(a)
}
#[inline(never)]
pub fn encode_unnamed(a: &Action) -> Result<Vec<u8>, rmp_serde::encode::Error> {
    rmp_serde::to_vec(a)
}
fn main() {
    let mut words: Vec<u64> = black_box(Vec::new());
    words.reserve(black_box(7));
    black_box(&words);
    let mut v = Vec::new();
    let mut w = &mut v;
    rmp::encode::write_map_len(&mut w, black_box(5)).unwrap();
    rmp::encode::write_array_len(&mut w, black_box(5)).unwrap();
    black_box(encode_named as fn(&Action) -> _);
    black_box(encode_unnamed as fn(&Action) -> _);
}
