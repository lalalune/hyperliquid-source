//! MIT. Defined-word witness for a single leaf, with the established output writer.
//! The middle word is opaque until overwritten. No pointers are materialized.
#[path = "../../../src/node115-funding-premium/output.rs"]
mod output;

use node115_funding_premium::{Book, Config, Level, Market, Slot};
use std::collections::{BTreeMap, BTreeSet};

fn main() {
    let orders = [
        Slot::Order {
            quantity: 1,
            next: None,
        },
        Slot::Order {
            quantity: 3,
            next: Some(2),
        },
        Slot::Order {
            quantity: 13,
            next: None,
        },
    ];
    let bids = [
        Level {
            signed_price: -120,
            head: Some(0),
        },
        Level {
            signed_price: -140,
            head: Some(1),
        },
    ];
    let asks = [Level {
        signed_price: 100,
        head: Some(1),
    }];
    let two = Book {
        levels: &bids,
        orders: &orders,
    };
    let one = Book {
        levels: &asks,
        orders: &orders,
    };
    let empty = Book {
        levels: &[],
        orders: &[],
    };
    let market = Market {
        dex: 1,
        decimals: &[6; 9],
    };
    let config = Config {
        default_notional: 300,
        notional_overrides: &BTreeMap::new(),
        divide_by_hundred: &BTreeSet::new(),
        impact_mode: false,
    };
    for (name, next) in [
        ("first", (10001, 200, empty, one)),
        ("second", (10004, u64::MAX, one, empty)),
        ("reference", (10002, 0, one, one)),
        ("present-zero", (10007, 100, one, one)),
    ] {
        let mut words = [0; 3];
        let mut folder = Vec::new();
        for (key, oracle, a, b) in [(10008, 100, two, one), (10007, 100, one, one), next] {
            let before = words;
            output::premium_into(&mut words, key, oracle, market, config, a, b).unwrap();
            // Offset +8 selects the variant, even for a computed zero.
            let row = if words[1] == 0 {
                (key, 1u64, oracle)
            } else {
                (key, 0, words[0])
            };
            println!(
                "{name} {key} {oracle} {} {} {} {} {} {} {}",
                before[0], before[2], words[0], words[1], words[2], row.1, row.2
            );
            let len = folder.len();
            folder.push(row);
            // In the machine code the output area now holds the working Vec.
            // Growth updates capacity and pointer, length increments elsewhere.
            words = [folder.capacity() as u64, 0, len as u64];
        }
        assert_eq!(folder.len(), 3);
    }
}
