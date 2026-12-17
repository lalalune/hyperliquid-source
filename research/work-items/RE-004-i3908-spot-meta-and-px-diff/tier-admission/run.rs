use node115_assets::{
    Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side,
    perp_notional::{MarginTables, NotionalError::*, PriceRoute, TierRows},
};
use std::{collections::BTreeMap, io::BufRead};
fn main() {
    let meta = PerpMeta::new(
        Pdi(4),
        vec![
            PerpAssetMeta {
                name: String::new(),
                sz_decimals: 2,
                max_leverage: 49
            };
            2
        ],
    );
    let asset = PerpAsset(40001);
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let addr = fields.next().unwrap();
        let owner =
            std::array::from_fn(|i| u8::from_str_radix(&addr[2 * i..2 * i + 2], 16).unwrap());
        let mut n = || fields.next().unwrap().parse::<u64>().unwrap();
        let id = n() as u32;
        let value = n() as u8;
        let kind = n();
        let plain_selector = n() as u8;
        let route = n();
        let px = n();
        let size = n();
        let trigger = n();
        let oracle = Px(n());
        let mut custom = BTreeMap::from([(49, TierRows::Tree(Default::default()))]);
        let rows = match kind {
            0 => TierRows::Ring(Default::default()),
            1 => TierRows::Tree(Default::default()),
            2 => TierRows::Ring([(8, value), (1, 255 - value)].into()),
            _ => TierRows::Tree([(8, 255 - value), (1, value)].into()),
        };
        custom.insert(50, rows);
        let tables = MarginTables {
            ids: &[25, id],
            custom: &custom,
        };
        let q = meta
            .grid_quantities(asset, px, size, (route != 0).then_some(trigger))
            .unwrap();
        let market_trigger = match route {
            2 => Some(Side::Bid),
            3 => Some(Side::Ask),
            _ => None,
        };
        match meta.check_order_prices(
            asset,
            q,
            oracle,
            PriceRoute {
                owner,
                plain_selector,
                market_trigger,
            },
            &tables,
        ) {
            Ok(()) => println!("ok"),
            Err(InvalidTrigger) => println!("trigger"),
            Err(InvalidLimit) => println!("limit"),
            Err(InvalidSelector(4)) => println!("85"),
            Err(ExcessExposure) => println!("6d"),
            Err(TierLimit(limit)) => println!("6c {:016x}", limit.to_bits()),
            Err(MissingTable(51)) => println!("missing"),
            err => panic!("{err:?}"),
        }
    }
}
