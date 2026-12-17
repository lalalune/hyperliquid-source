//! A block with one sample and no new distribution event at block end.
use exchange::{
    dex_registry::{registry::Pdi, schema::DexMetadata},
    orchestrator::{Exchange, PerpDexClearinghouse},
};

fn main() {
    let mut exchange = Exchange::new();
    let main = DexMetadata::Main {
        asset_to_recent_oi: vec![],
        override_max_oi_per_second: vec![],
        reset_recent_oi_bucket_guard: vec![],
        assets_at_open_interest_cap: vec![],
    };
    let mut ch = PerpDexClearinghouse::default();
    ch.funding_samples.insert(0, vec![0.0002]);
    exchange.dex_registry.register_main(main, ch).unwrap();
    exchange.begin_block(1, 1000);
    #[cfg(baseline)]
    let summary = exchange.end_block(true);
    #[cfg(not(baseline))]
    let summary = exchange.end_block();
    let after = &exchange.dex_registry.get(Pdi(0)).unwrap().clearinghouse;
    let sample = after.funding_samples.get(&0);
    println!(
        "height={} distributed={} key_present={} samples={sample:?}",
        summary.height,
        summary.updated_funding_rates,
        sample.is_some()
    );
    assert_eq!(summary.updated_funding_rates, 0);
    assert_eq!(sample.unwrap(), &[0.0002]);
}
