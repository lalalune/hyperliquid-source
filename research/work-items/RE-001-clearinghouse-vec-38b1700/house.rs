// Layout probe for the outer Vec visitor only. Field types are stand-ins.
#![allow(dead_code)]
use serde::Deserialize;
#[derive(Deserialize)]
pub struct Clearinghouse {
    meta: Vec<(String, u64)>,
    user_states: Vec<String>,
    oracle: Vec<Vec<u64>>,
    total_net_deposit: i64,
    total_non_bridge_deposit: u64,
    perform_auto_deleveraging: bool,
    adl_shortfall_remaining: u64,
    bridge2_withdraw_fee: u64,
    daily_exchange_scaled_and_raw_vlms: Vec<(u64, u64)>,
    #[cfg(control)]
    halted_assets: Vec<u64>,
    #[cfg(not(control))]
    halted_assets: std::collections::BTreeSet<u64>,
    override_max_signed_distances_from_oracle: Vec<(u64, f64)>,
    max_withdraw_leverage: u64,
    last_set_global_time: u64,
    lnsgt: u64,
    usdc_ntl_scale: u64,
    isolated_external: Vec<(u64, f64)>,
    isolated_oracle: Vec<(u64, f64)>,
    moh: [[u64; 32]; 4],
    znfn: u64,
}
const _: () = assert!(std::mem::size_of::<Clearinghouse>() == 0x510);
type Rows = Vec<Clearinghouse>;
pub fn append(v: &mut Rows, item: Clearinghouse) {
    v.push(item)
}
