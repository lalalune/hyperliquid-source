#![forbid(unsafe_code)]
use serde::Serialize;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum TwapStatus {
    Running {
        #[serde(rename = "twapId")]
        twap_id: u64,
    },
    Error(String),
}
#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CancelStatus {
    Success,
    Error(String),
}
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderStatus {
    Filled {
        #[serde(rename = "totalSz")]
        total_sz: f64,
        #[serde(rename = "avgPx")]
        avg_px: f64,
        oid: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cloid: Option<[u8; 16]>,
    },
    Resting {
        oid: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        cloid: Option<[u8; 16]>,
    },
    Error(String),
    WaitingForFill,
    WaitingForTrigger,
}
#[derive(Serialize)]
pub struct TwapOrder {
    status: TwapStatus,
}
#[derive(Serialize)]
pub struct TwapCancel {
    status: CancelStatus,
}
#[derive(Serialize)]
pub struct OrderData {
    statuses: Vec<OrderStatus>,
}
#[derive(Serialize)]
pub struct CancelData {
    statuses: Vec<CancelStatus>,
}
#[derive(Serialize)]
pub struct TrailingStop {
    oid: u64,
}
type Json<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>>;
type Named<'a> = &'a mut rmp_serde::Serializer<
    &'a mut Vec<u8>,
    rmp_serde::config::StructMapConfig<rmp_serde::config::DefaultConfig>,
>;
type Owned<'a> = &'a mut rmp_serde::Serializer<Vec<u8>>;
fn main() {
    use std::hint::black_box as keep;
    macro_rules! emit {
        ($t:ty) => {{
            keep(<$t>::serialize::<Json> as *const ());
            keep(<$t>::serialize::<Named> as *const ());
            keep(<$t>::serialize::<Owned> as *const ());
        }};
    }
    emit!(TwapOrder);
    emit!(TwapCancel);
    emit!(OrderData);
    emit!(CancelData);
    emit!(TrailingStop);
    emit!(CancelStatus);
    emit!(OrderStatus);
}
