use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[inline(never)]
fn init_cache() -> Mutex<BTreeMap<Chain, BTreeMap<u128, [u8; 20]>>> {
    Mutex::new(BTreeMap::new())
}

static CACHE: LazyLock<Mutex<BTreeMap<Chain, BTreeMap<u128, [u8; 20]>>>> =
    LazyLock::new(init_cache);

#[inline(never)]
#[unsafe(no_mangle)]
pub fn lookup_cached_bridge_address(key: u128, chain: Chain) -> Option<[u8; 20]> {
    CACHE.lock().get(&chain)?.get(&key).copied()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lookup_hit_and_miss() {
        assert_eq!(lookup_cached_bridge_address(99, Chain::Local), None);
        let mut inner = BTreeMap::new();
        inner.insert(12345u128, [0xABu8; 20]);
        CACHE.lock().insert(Chain::Mainnet, inner);
        assert_eq!(lookup_cached_bridge_address(12345, Chain::Mainnet), Some([0xABu8; 20]));
        assert_eq!(lookup_cached_bridge_address(12345, Chain::Testnet), None);
        assert_eq!(lookup_cached_bridge_address(54321, Chain::Mainnet), None);
    }
}
