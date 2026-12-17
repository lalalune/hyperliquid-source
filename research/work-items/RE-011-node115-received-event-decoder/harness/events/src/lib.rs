use alloy_primitives::{Address, Log, U256};
use alloy_sol_types::SolEvent;
alloy_sol_types::sol! {
    event Received(address indexed user, uint256 amount);
}
pub fn received(log: &Log) -> Option<(Address, U256)> {
    if log.address != alloy_primitives::address!("2222222222222222222222222222222222222222") { return None; }
    match Received::decode_log_data(&log.data) { Ok(r) => Some((r.user, r.amount)), Err(e) => { std::hint::black_box(&e); None } }
}
pub fn received_amount(log: &Log) -> Option<U256> {
    Received::decode_log_data(&log.data).ok().map(|r| r.amount)
}
