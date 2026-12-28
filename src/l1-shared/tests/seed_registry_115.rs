use l1_shared::hyperliquidity::{SeedMarket, SeedOrder, SeedRange, SeedRegistry};
use std::num::NonZeroU64;

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-001-node115-hyperliquidity-seed-38bc000/registry.tsv"
);

#[test]
fn seed_commit_and_retry() {
    let mut successes = 0;
    let mut errors = 0;
    for (index, row) in VECTORS.lines().skip(1).enumerate() {
        let cols = row.split('\t').collect::<Vec<_>>();
        assert_eq!(cols.len(), 18);
        let n = |i: usize| cols[i].parse::<u64>().unwrap();
        let order = SeedOrder {
            start_price: n(0),
            spot: n(1),
            order_size: n(2),
            levels: n(3),
            seeded_levels: n(4),
            funding_cap: n(5),
        };
        let found = cols[6] == "same";
        let market = SeedMarket {
            total: if found { n(7) } else { 0 },
            hold: if found { n(8) } else { 0 },
            quote_token: n(9),
            max_supply: (cols[10] != "-1").then(|| n(10)),
            base_wei_per_sz: NonZeroU64::new(10u64.pow(cols[11].parse().unwrap())).unwrap(),
            tick_exponent: cols[12].parse().unwrap(),
            special_tick: n(13) != 0,
            token_name: cols[14],
        };
        let mut registry = SeedRegistry::default();
        let mut context = 9876;
        let result = registry.seed(order, market, &mut context);
        if cols[15] != "ok" {
            assert_eq!(result, Err(cols[15]), "case {index}");
            assert_eq!(context, 9876);
            assert!(registry.by_spot.is_empty());
            errors += 1;
            continue;
        }
        assert_eq!(result, Ok(n(16)), "case {index}");
        let expected = (cols[17] != "-").then(|| SeedRange {
            prices: cols[17].split(',').map(|v| v.parse().unwrap()).collect(),
            order_size: order.order_size,
        });
        assert_eq!(registry.by_spot.len(), 1);
        assert_eq!(
            registry.by_spot.get(&order.spot),
            Some(&expected),
            "case {index}"
        );
        assert_eq!(context, order.start_price);
        let before = registry.clone();
        let retry = SeedOrder {
            start_price: order.start_price + 1,
            ..order
        };
        assert_eq!(
            registry.seed(retry, market, &mut context),
            Err("Hyperliquidity already exists")
        );
        assert_eq!(context, order.start_price);
        assert_eq!(registry, before);
        successes += 1;
    }
    assert_eq!((successes, errors), (39, 43));
}
