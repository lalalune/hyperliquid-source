use serde::Serialize;
use std::hint::black_box;
use crate::scale::Scale;
#[derive(Serialize)]
pub struct State {
    meta: Vec<String>,
    user_states: std::collections::BTreeMap<u64, Vec<u64>>,
    users: Vec<[u8; 20]>,
    total_net_deposit: Option<u64>,
    total_non_bridge_deposit: Option<u64>,
    perp_fee: Option<u64>,
    spot_fee: Option<u64>,
    usdc_ntl_scale: Scale,
    tail: Vec<String>,
}
pub fn run() {
    if let Some(v) = black_box(None::<State>) {
        let mut owned = rmp_serde::Serializer::new(Vec::new()).with_struct_map();
        let _ = black_box(v.serialize(&mut owned));
    }
}
