use node115_assets::{
    perp_admission::*,
    perp_notional::{MarginTables, NotionalError},
    *,
};
use node115_order_group_admission::conversion::spot::{Lookup, SpotRegistry};
use std::io::BufRead;
fn main() {
    let spot = SpotRegistry {
        first_tokens: &[0, 1, 2],
        token_markets: &[&[0], &[1], &[2]],
        outcomes: &[(7, [1, 2])].into(),
        token_outcomes: &[(1, 7), (2, 7)].into(),
        excluded: &Default::default(),
    };
    let custom = Default::default();
    let metas: Vec<_> = (0..9990)
        .map(|i| {
            PerpMeta::new(
                Pdi(i),
                [0, 1]
                    .map(|l| PerpAssetMeta {
                        name: String::new(),
                        sz_decimals: ((i + l) % 7) as u8,
                        max_leverage: 1,
                    })
                    .into(),
            )
        })
        .collect();
    let dexes: Vec<_> = metas
        .iter()
        .map(|meta| DexPrices {
            meta,
            tables: MarginTables {
                ids: if meta.pdi.0 % 2 == 0 {
                    &[1, 25]
                } else {
                    &[25, 1]
                },
                custom: &custom,
            },
        })
        .collect();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        let n: usize = f.next().unwrap().parse().unwrap();
        let hex = f.next().unwrap();
        let row = std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap());
        let mut key = None;
        let mut selected = None;
        let out = admit_row_prices(
            &dexes[..n],
            &row,
            |k| {
                key = Some(k);
                spot.resolve(k)
            },
            |a| {
                selected = Some(a);
                WirePriceState {
                    owner: [0; 20],
                    oracle: Px(100000),
                    distance: 0.5,
                    activation: Activation {
                        current: (0, 0, 0),
                        required: (0, 0, 0),
                        counter: 6000,
                        minimum: 6000,
                        base: 0,
                    },
                }
            },
        );
        use RowPriceError::*;
        match out {
            Ok((a, q)) => {
                assert_eq!(selected, Some(a));
                println!("1a2 {} {} {}", a.0, q.limit.raw(), q.lots.raw())
            }
            Err(UnknownPerp(a)) => {
                assert!(selected.is_none());
                println!("64 {}", a.0)
            }
            Err(UnknownSpot) => println!("195 {}", key.unwrap()),
            Err(SpotOnPerpRoute) => println!("67 {}", key.unwrap()),
            Err(Wire(WirePriceError::Admission(AdmissionError::Price(
                NotionalError::TierLimit(v),
            )))) => println!("6c {v}"),
            Err(Wire(WirePriceError::Grid(e))) => println!("{:x}", e.rejection_tag().unwrap()),
            Err(Wire(WirePriceError::Admission(AdmissionError::OutsideBand(v)))) => {
                println!("63 {v}")
            }
            other => panic!("{other:?}"),
        }
    }
}
