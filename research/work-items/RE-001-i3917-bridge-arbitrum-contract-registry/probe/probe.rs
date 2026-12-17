use std::collections::BTreeMap;
use std::sync::LazyLock;
use strum::IntoEnumIterator;
use ext::{EvmChain, CFG, file_exists, read_json};
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Deserialize)]
pub struct Cid(pub u128);
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize)]
pub struct H160(pub [u8; 20]);
pub static TOUCH: LazyLock<(u64, u64, u64)> = LazyLock::new(|| (std::env::args().count() as u64, 1, 2));
#[no_mangle]
pub fn contract_addresses() -> Result<BTreeMap<EvmChain, BTreeMap<Cid, H160>>, u8> {
    let m: BTreeMap<EvmChain, BTreeMap<&str, &str>> = {
        let mut m = BTreeMap::new();
        m.insert(EvmChain::Arbitrum, {
            let mut a = BTreeMap::new();
            a.insert("Usdc2Mainnet", "0xaf88d065e77c8cC2239327C5EDb3A432268e5831");
            a.insert("Bridge2Mainnet", "0x2Df1c51E09aECF9cacB7bc98cB1742757f163dF7");
            a
        });
        m.insert(EvmChain::ArbitrumTestnet, {
            let mut t = BTreeMap::new();
            t.insert("Bridge2Testnet", "0x08cfc1B6b2dCF36A1480b99353A354AA8AC56f89");
            t.insert("Usdc2Testnet", "0x1baAbB04529D43a73232B713C0FE471f7c7334d5");
            t
        });
        m
    };
    let mut res: BTreeMap<EvmChain, BTreeMap<Cid, H160>> = m
        .into_iter()
        .map(|(c, kv)| (c, kv.into_iter().map(|(k, v)| (Cid(ext::short_key(k)), H160(ext::parse_h160(v).unwrap()))).collect()))
        .collect();
    for chain in EvmChain::iter() {
        let path = format!("{}/contract_addresses/{}.json", CFG.dir, chain);
        if file_exists(&path) {
            LazyLock::force(&TOUCH);
            let parsed: BTreeMap<Cid, H160> = read_json(&path).unwrap();
            let old = res.insert(chain, parsed.clone());
            if let Some(old) = old {
                for (k, _v) in old {
                    if !parsed.contains_key(&k) {
                        std::hint::black_box(());
                    }
                }
            }
        } else {
            LazyLock::force(&TOUCH);
        }
    }
    Ok(res)
}
