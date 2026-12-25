#![forbid(unsafe_code)]
//! Non-outcome spot token name helper (node #115 0x3c49700 behavior,
//! l1/src/spot_meta.rs:119:33).

use base::SpotMeta;

pub fn spot_token_name(meta: &SpotMeta, token: usize) -> String {
    if token == 0 {
        return "USDC".to_string();
    }
    meta.token_infos.get(token).unwrap().name.clone()
}
