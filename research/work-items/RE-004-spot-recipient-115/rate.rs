use serde::Deserialize;
#[derive(Deserialize, Debug)]
pub struct Share {
    pub deployer_trading_fee_share: u64,
}
#[inline(never)]
pub fn read(text: &str) -> serde_json::Result<Share> {
    serde_json::from_str(text)
}
#[inline(never)]
pub fn rate(text: &str) -> serde_json::Result<u64> {
    serde_json::from_str(text)
}
fn main() {
    std::hint::black_box(read as fn(&str) -> _);
    std::hint::black_box(rate as fn(&str) -> _);
}
