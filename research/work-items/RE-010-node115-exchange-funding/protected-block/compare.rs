#![forbid(unsafe_code)]
use exchange::{
    begin_block::{Bucket, FundingRow},
    clock::ExchangeTime,
    funding_rate::Config,
};
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let (mode, lev) = line.split_once(' ').unwrap();
        let mode = mode.parse().unwrap();
        let lev = lev.parse().unwrap();
        let mut ex = exchange();
        let other = [255; 20];
        assert!(other > PROTECTED);
        install(&mut ex, PROTECTED, 0, mode, lev, 3, 120);
        install(&mut ex, other, 0, 1, lev, -2, 100);
        let ch = house(&mut ex);
        for key in [PROTECTED, other] {
            ch.funding.accounts.get_mut(&key).unwrap().cross_balance = 100;
            if lev == 0 {
                ch.funding.zero_leverage.insert((key, 0));
            }
        }
        ch.funding
            .accounts
            .get_mut(&other)
            .unwrap()
            .positions
            .get_mut(&0)
            .unwrap()
            .funding_accumulators = [0; 3];
        ch.funding.absolute_sizes.insert(0, 5);
        ch.oracle_prices[0] = 1000000;
        ch.funding_samples.insert(0, vec![0.0002, 0.0004]);
        let secondary = User {
            aggregate: 1000,
            assets: [(
                0,
                Row {
                    price: 1,
                    side_values: [1234; 2],
                    side_quantities: [0; 2],
                    size: 1,
                    leverage: 7,
                },
            )]
            .into(),
        };
        ch.margin
            .leverage_index
            .insert(PROTECTED, secondary.clone());
        ch.funding.leverage_users.insert(PROTECTED, secondary);
        ex.accept_perp_margin_tables(PROTECTED, &[row(0, true)])
            .unwrap();
        let empty = Default::default();
        let rows = [FundingRow {
            group: exchange::assets::Pdi(0),
            item_count: 1,
            exclusions: &Default::default(),
            config: Config {
                baselines: &empty,
                correction_bounds: &empty,
                default_correction_bound: 0.0005,
                multipliers: &empty,
            },
        }];
        let mut bucket = Bucket {
            interval_ms: 1000.try_into().unwrap(),
            last_bucket: 1,
        };
        let stamp = ExchangeTime::from_words([0xfd0016, 59, 501]).unwrap();
        let result = ex.begin_block_and_settle(21, stamp, &mut bucket, &rows);
        let ch = house(&mut ex);
        assert_eq!(ch.funding.zero_leverage.contains(&(other, 0)), lev == 0);
        let (batch, reports) = match result {
            Ok(Some(v)) => v,
            Err(e) => {
                println!("stop {e:?}");
                continue;
            }
            _ => panic!(),
        };
        assert_eq!(batch.rates[&0].to_bits(), 0x3eea36e2eb1c432c);
        assert!(ch.funding_samples[&0].is_empty());
        assert!(!ch.funding.zero_leverage.contains(&(PROTECTED, 0)));
        let user = &ch.funding.accounts[&PROTECTED];
        let pos = &user.positions[&0];
        let terms = ch.margin.terms[&(PROTECTED, PerpAsset(0))];
        let index = &ch.margin.leverage_index[&PROTECTED];
        let [a, b, c] = pos.funding_accumulators;
        println!(
            "{} {} {} {} {} {} {} {} {a} {b} {c} {}",
            pos.margin_mode,
            terms.leverage,
            terms.table_id,
            index.assets[&0].leverage,
            index.aggregate,
            user.cross_balance,
            pos.isolated_balance,
            ch.funding.accounts[&other].positions[&0].isolated_balance,
            reports[0].total_payment
        );
    }
}
