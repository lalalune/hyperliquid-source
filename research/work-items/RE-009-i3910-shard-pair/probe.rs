#![forbid(unsafe_code)]
// The storage guard searches the entire rendered home for each shard name.
#[cfg(not(test))]
use std::hint::black_box;
#[inline(never)]
fn conflicts(home: &str, shard: &str) -> bool {
    home.contains(shard)
}
#[inline(never)]
fn allowed(home: &str, shards: &[&str]) -> bool {
    shards.iter().all(|s| !home.contains(*s))
}
#[cfg(not(test))]
fn main() {
    black_box(conflicts as fn(&str, &str) -> bool);
    black_box(allowed as fn(&str, &[&str]) -> bool);
}

#[test]
fn groups_are_case_sensitive() {
    let core = ["Exchange", "Rpc"];
    let evm = ["EvmState"];
    assert!(!allowed("preExchangeSuffix", &core));
    assert!(!allowed("/prefix/Rpcx", &core));
    assert!(!allowed("私EvmState件", &evm));
    assert!(allowed("/prefix/Exchange/Rpc", &evm));
    assert!(allowed("preEvmState", &core));
    assert!(allowed("/exchange/rpc/EVMSTATE", &core));
    assert!(allowed("/exchange/rpc/EVMSTATE", &evm));
}

#[test]
fn arbitrary_search_boundaries() {
    for n in [0, 1, 2, 3, 15, 16, 17, 31, 32, 33, 255] {
        let needle = "x".repeat(n);
        let text = format!("λ{needle}ß");
        assert!(conflicts(&text, &needle));
        assert!(!conflicts(&text, &format!("{needle}x")));
        assert_eq!(conflicts("", &needle), n == 0);
        assert!(conflicts(&text, "ß"));
    }
}
