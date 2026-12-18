
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
#[allow(dead_code)]
struct SignedAuthorizationWire {
    chain_id: alloy_primitives::U256,
    address: alloy_primitives::Address,
    #[serde(with = "alloy_serde::quantity")]
    nonce: u64,
    y_parity: u8,
    r: alloy_primitives::U256,
    s: alloy_primitives::U256,
}

#[inline(never)]
pub fn read_authorizations(text: &str) -> bool {
    serde_json::from_str::<Vec<SignedAuthorizationWire>>(text).is_ok()
}

