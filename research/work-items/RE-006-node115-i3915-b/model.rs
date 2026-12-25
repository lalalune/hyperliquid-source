// Logical map and default positive fee lanes only. No physical bucket ordering.
use std::collections::BTreeMap;

fn main() {
    for role in 0..=1 {
        let rate = if role == 0 { 0.0001 } else { 0.00045 };
        for tag in 0..=3 {
            let markets = BTreeMap::from([
                (10000, (0.25_f64, 0)),
                (10001, (2., 2)),
                (10002, (3., 1)),
                (10003, (1.5, tag)),
            ]);
            for key in 10000..=10004 {
                let (scale, flag) = markets.get(&key).copied().unwrap_or((1., 1));
                let active = flag != 3;
                let factor = if flag == 0 { 0.1 } else { 1. };
                let extra = if active { scale } else { 0. };
                let total = (extra * rate * factor + extra.max(1.) * rate * factor) * 1e9;
                let debit = total as u64;
                let bits = (debit as f64 / 1e9).to_bits();
                println!("{role} {tag} {key} {} {} {} {debit} {bits}",
                    active as u8, scale.to_bits(), (flag == 0) as u8);
            }
        }
    }
}
