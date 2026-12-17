use node115_assets::{
    Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px, Side,
    perp_admission::{Activation, AdmissionError::*, PriceChecks},
    perp_notional::{MarginTables, NotionalError::*, PriceRoute},
};
use std::io::BufRead;
fn main() {
    let meta = PerpMeta::new(
        Pdi(1),
        vec![PerpAssetMeta {
            name: "X".into(),
            sz_decimals: 2,
            max_leverage: 49,
        }],
    );
    let asset = PerpAsset(10000);
    let tables = MarginTables {
        ids: &[1],
        custom: &Default::default(),
    };
    for row in std::io::stdin().lock().lines() {
        let row = row.unwrap();
        let mut f = row.split_whitespace();
        let k = f.next().unwrap();
        let owner = std::array::from_fn(|i| u8::from_str_radix(&k[2 * i..2 * i + 2], 16).unwrap());
        let mut n = || f.next().unwrap().parse::<u64>().unwrap();
        let a = [n() as u32, n() as u32, n() as u32];
        let b = [n() as u32, n() as u32, n() as u32];
        let (counter, base, minimum) = (n(), n(), n());
        let activation = Activation {
            current: (a[0] as i32, a[1], a[2]),
            required: (b[0] as i32, b[1], b[2]),
            counter,
            base,
            minimum,
        };
        assert_eq!(
            activation.status(),
            mixed::select(a, b, counter, base, minimum)
        );
        let plain_selector = n() as u8;
        let route = n();
        let (limit, lots, trigger, oracle, distance) =
            (n(), n(), n(), Px(n()), f64::from_bits(n()));
        let q = meta
            .grid_quantities(
                asset,
                limit * 10000,
                lots * 1000000,
                (route != 0).then_some(trigger * 10000),
            )
            .unwrap();
        let market_trigger = match route {
            2 => Some(Side::Bid),
            3 => Some(Side::Ask),
            _ => None,
        };
        let checks = PriceChecks {
            oracle,
            activation,
            distance,
            route: PriceRoute {
                owner,
                plain_selector,
                market_trigger,
            },
        };
        print!("{} ", activation.status());
        match meta.admit_order_prices(asset, q, checks, &tables) {
            Ok(()) => println!("1a2"),
            Err(Inactive(v)) => println!("78 {v}"),
            Err(OutsideBand(v)) => println!("63 {:016x}", v.to_bits()),
            Err(Price(InvalidLimit)) => println!("c8 0"),
            Err(Price(InvalidTrigger)) => println!("c8 9"),
            Err(Price(InvalidSelector(4))) => println!("85"),
            Err(Price(ExcessExposure)) => println!("6d"),
            Err(Price(TierLimit(_))) => println!("6c"),
            other => panic!("{other:?}"),
        }
    }
}
