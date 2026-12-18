
#[derive(serde::Deserialize)]
#[allow(dead_code)]
struct L1ToEvmNativeTokenTransfer {
    wei: alloy_primitives::U256,
    user: alloy_primitives::Address,
}

#[inline(never)]
pub fn transfer_queue(raw: &str) -> bool {
    serde_json::from_str::<Vec<L1ToEvmNativeTokenTransfer>>(raw).is_ok()
}

