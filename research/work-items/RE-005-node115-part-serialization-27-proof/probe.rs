// Offline driver for the independently compiled encoder.
use node115_asset_metadata_encoder::{
    AssetMetadata, GrowthMode, MarginMode, encode_without_margin_tables,
};
use std::io::{self, BufRead};

fn main() {
    let mut asset = AssetMetadata {
        sz_decimals: 6,
        name: "XYZ",
        max_leverage: 50,
        margin_table_id: 56,
        only_isolated: false,
        is_delisted: false,
        margin_mode: MarginMode::Normal,
        growth_mode: GrowthMode::Enabled,
        last_fee_scale_change_time: None,
        deployer_fee_scale: None,
    };
    let mut rows = vec![asset];
    asset.deployer_fee_scale = Some(1.0);
    rows.push(asset);
    rows.push(rows[0]);
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (count, token) = line.split_once(' ').unwrap();
        let values = &rows[..count.parse::<usize>().unwrap()];
        println!(
            "{}",
            encode_without_margin_tables(values, token.parse().unwrap()).unwrap()
        );
    }
}
