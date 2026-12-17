#![forbid(unsafe_code)]
use std::io::{self, BufRead};

fn main() {
    for line in io::stdin().lock().lines() {
        let words: Vec<i64> = line
            .unwrap()
            .split_whitespace()
            .map(|v| v.parse().unwrap())
            .collect();
        let [mode, lev, size, total]: [i64; 4] = words.try_into().unwrap();
        let mut ex = exchange();
        install(&mut ex, PROTECTED, 0, mode as u8, lev as u32, 0, 120);
        let ch = house(&mut ex);
        let user = ch.funding.accounts.get_mut(&PROTECTED).unwrap();
        user.cross_balance = 100;
        user.positions.get_mut(&0).unwrap().size = size;
        ch.funding.absolute_sizes.insert(0, total);
        if lev == 0 {
            ch.funding.zero_leverage.insert((PROTECTED, 0));
        }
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
        ch.margin.leverage_index.insert(PROTECTED, secondary);
        let fault = match ex.accept_perp_margin_tables(PROTECTED, &[row(0, true)]) {
            Ok(()) => 0,
            Err(PerpSubmissionError::InvalidState) => 1,
            other => panic!("{other:?}"),
        };
        let ch = house(&mut ex);
        assert!(ch.funding.touched.contains(&PROTECTED));
        assert!(!ch.funding.zero_leverage.contains(&(PROTECTED, 0)));
        let user = &ch.funding.accounts[&PROTECTED];
        let terms = ch.margin.terms[&(PROTECTED, PerpAsset(0))];
        let index = &ch.margin.leverage_index[&PROTECTED];
        println!(
            "{fault} {} {} {} {} {} {} {}",
            ch.funding.absolute_sizes[&0],
            user.positions[&0].margin_mode,
            terms.leverage,
            terms.table_id,
            user.cross_balance,
            index.assets[&0].leverage,
            index.aggregate
        );
    }
}
