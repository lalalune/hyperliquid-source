// MIT. Independent implementation of the statically established #115 contract.
#![forbid(unsafe_code)]
#[path = "search.rs"] mod search;
#[inline(never)]
pub fn short_name(name: &str) -> u8 {
    if name.len() < 2 || name.len() > 4 { return 0; }
    for needle in ["nyse", "cme", "hl", "hyp", "hkex", "lse", "krx", "sgx", "cboe", "ice", "usd", "eth", "btc", "sol"] {
        if search::contains(needle, name) { return 1; }
    }
    if name.chars().any(|c| !c.is_ascii_lowercase()) { return 2; }
    3
}
