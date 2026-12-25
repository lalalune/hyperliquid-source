#[path = "../output.rs"]
mod output;
use node115_funding_premium::{Book, Config, Fault, Level, Market, Slot};
use output::premium_into;

#[test]
fn reused_output_words() {
    let orders = [Slot::Order {
        quantity: 8,
        next: None,
    }];
    let left = [Level {
        signed_price: -10,
        head: Some(0),
    }];
    let right = [Level {
        signed_price: 14,
        head: Some(0),
    }];
    let first = Book {
        levels: &left,
        orders: &orders,
    };
    let second = Book {
        levels: &right,
        orders: &orders,
    };
    let empty = Book {
        levels: &[],
        orders: &[],
    };
    let market = Market {
        dex: 0,
        decimals: &[6],
    };
    let config = Config {
        default_notional: 70,
        notional_overrides: &Default::default(),
        divide_by_hundred: &Default::default(),
        impact_mode: false,
    };
    let mut words = [0x7ff8000000000042, u64::MAX, 99];
    for (label, oracle, a, b, expected) in [
        ("oracle", 0, first, second, [0x7ff8000000000042, 0, 99]),
        ("present", 16, first, second, [(-0.25f64).to_bits(), 10, 14]),
        ("first", 16, empty, second, [(-0.25f64).to_bits(), 0, 14]),
        ("flat", 12, first, second, [0, 10, 14]),
        ("second", 16, first, empty, [0, 0, 14]),
    ] {
        let ptr = words.as_ptr();
        let result = premium_into(&mut words, 0, oracle, market, config, a, b).unwrap();
        assert_eq!(result.as_ptr(), ptr);
        assert_eq!(*result, expected, "{label}");
        println!("record {label} {} {} {}", result[0], result[1], result[2]);
    }
    let before = words;
    assert_eq!(
        premium_into(&mut words, 1, 16, market, config, first, second),
        Err(Fault::Market)
    );
    assert_eq!(words, before);
}
