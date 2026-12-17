use std::sync::LazyLock;
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, strum::EnumIter)]
pub enum EvmChain { Localhost, Mainnet, Arbitrum, ArbitrumTestnet, Optimism, Base, HlUnitTest, HlLocal, HlSandbox, HlTestnet, HlMainnet }
impl std::fmt::Display for EvmChain {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self { EvmChain::Localhost => "Localhost", EvmChain::Mainnet => "Mainnet", EvmChain::Arbitrum => "Arbitrum", EvmChain::ArbitrumTestnet => "ArbitrumTestnet", EvmChain::Optimism => "Optimism", EvmChain::Base => "Base", EvmChain::HlUnitTest => "HlUnitTest", EvmChain::HlLocal => "HlLocal", EvmChain::HlSandbox => "HlSandbox", EvmChain::HlTestnet => "HlTestnet", EvmChain::HlMainnet => "HlMainnet" })
    }
}
#[repr(C)]
pub struct Cfg { pub a: [u64; 6], pub dir: String, pub b: u64 }
pub static CFG: LazyLock<Cfg> = LazyLock::new(|| Cfg { a: [0; 6], dir: std::env::var("HLDIR").unwrap_or_default(), b: 0 });
#[inline(never)]
pub fn file_exists(p: &str) -> bool { std::path::Path::new(p).is_file() }
#[track_caller]
pub fn read_json<T: serde::de::DeserializeOwned>(p: &str) -> anyhow::Result<T> {
    let s = std::fs::read_to_string(p)?;
    Ok(serde_json::from_str(&s)?)
}
#[inline(never)]
pub fn short_key(s: &str) -> u128 { let mut k = 0u128; for (i, b) in s.bytes().enumerate().take(16) { k |= (b as u128) << (8 * i); } k }
#[inline(never)]
pub fn parse_h160(s: &str) -> anyhow::Result<[u8; 20]> { let mut o = [0u8; 20]; for (i, c) in s.as_bytes()[2..].chunks(2).enumerate().take(20) { o[i] = u8::from_str_radix(std::str::from_utf8(c)?, 16)?; } Ok(o) }
