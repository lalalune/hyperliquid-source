use node115_assets::{
    Pdi, PerpAsset, PerpAssetMeta, PerpMeta, Px,
    perp_admission::{Activation, AdmissionError::*, WirePriceError::*, WirePriceState},
    perp_notional::{MarginTables, NotionalError::*},
};
use std::io::BufRead;

fn decode<const N: usize>(s: &str) -> [u8; N] {
    assert_eq!(s.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
}
fn main() {
    let tables = MarginTables {
        ids: &[1],
        custom: &Default::default(),
    };
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut f = line.split_whitespace();
        let row = decode(f.next().unwrap());
        let owner = decode(f.next().unwrap());
        let d = f.next().unwrap().parse().unwrap();
        let counter = f.next().unwrap().parse().unwrap();
        let oracle = Px(f.next().unwrap().parse().unwrap());
        let state = WirePriceState {
            owner,
            oracle,
            distance: 0.5,
            activation: Activation {
                current: (0, 0, 0),
                required: (0, 0, 0),
                counter,
                minimum: 6000,
                base: 0,
            },
        };
        let meta = PerpMeta::new(
            Pdi(1),
            vec![PerpAssetMeta {
                name: "X".into(),
                sz_decimals: d,
                max_leverage: 1,
            }],
        );
        match meta.admit_wire_prices(PerpAsset(10000), &row, state, &tables) {
            Ok(q) => println!(
                "1a2 {} {} {}",
                q.limit.raw(),
                q.lots.raw(),
                q.trigger.map_or(0, |p| p.raw())
            ),
            Err(ReduceOnlyRequired) => println!("19c"),
            Err(Grid(e)) => println!("{:x}", e.rejection_tag().unwrap()),
            Err(ZeroLots) => println!("62"),
            Err(ZeroClientId) => println!("84"),
            Err(Admission(Price(InvalidSelector(4)))) => println!("85"),
            Err(Admission(Price(InvalidTrigger))) => println!("c8 9"),
            Err(Admission(Price(InvalidLimit))) => println!("c8 0"),
            Err(Admission(Price(TierLimit(v)))) => println!("6c {v}"),
            Err(Admission(Price(ExcessExposure))) => println!("6d"),
            Err(Admission(Inactive(v))) => println!("78 {v}"),
            Err(Admission(OutsideBand(v))) => println!("63 {v}"),
            e => panic!("{e:?}"),
        }
    }
}
