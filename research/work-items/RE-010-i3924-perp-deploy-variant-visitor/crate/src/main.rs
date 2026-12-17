#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Deserialize;
#[derive(Deserialize, Debug)]
#[serde(rename_all = "camelCase")]
pub enum PerpDeploy {
    RegisterAsset(u64),
    SetOracle(u64),
    InsertMarginTable(u64),
    SetFeeRecipient(u64),
    HaltTrading(u64),
    SetMarginTableIds(u64),
    SetOpenInterestCaps(u64),
    SetFundingMultipliers(u64),
    SetMarginModes(u64),
    #[serde(alias = "setFeeScale")]
    SetDeployerFees(u64),
    SetFundingInterestRates(u64),
    DisableDex(u64),
    SetPerpAnnotation(u64),
    MigrateDexQuoteToken(u64),
    SetFundingClamps(u64),
    Hip3Star(u64),
}
fn main() {
    let b = std::fs::read("x").unwrap();
    let v: Result<PerpDeploy, _> = rmp_serde::from_slice(&b);
    println!("{:?}", v);
    let w: Result<PerpDeploy, _> = rmp_serde::from_read(&b[..]);
    println!("{:?}", w);
}
