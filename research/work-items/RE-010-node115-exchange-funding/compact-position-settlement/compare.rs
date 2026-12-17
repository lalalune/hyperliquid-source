use settlement::{settle_compact, Position, Timestamp};
use std::{collections::VecDeque, io::BufRead};

fn row(k: u64) -> (u64, Position) {
    (
        k,
        Position {
            margin_mode: u8::from(k == 3),
            isolated_balance: 21 + k as i64,
            size: [1, 1, -1, -1, 0][k as usize],
            funding_accumulators: [1, -2, 3],
        },
    )
}

fn main() {
    let rates = (0..5).map(|k| (k, 1e24)).collect();
    for line in std::io::stdin().lock().lines() {
        let input: Vec<u64> = line
            .unwrap()
            .split_whitespace()
            .map(|s| s.parse().unwrap())
            .collect();
        let head = input[0] as usize;
        let keys = &input[2..];
        assert_eq!(keys.len(), input[1] as usize);
        let mut ring = VecDeque::with_capacity(5);
        for _ in 0..head {
            ring.push_back(row(0));
        }
        for _ in 0..head {
            ring.pop_front();
        }
        ring.extend(keys.iter().copied().map(row));
        assert_eq!(ring.as_slices().0.len(), keys.len().min(5 - head));
        let mut cross = 100;
        let time = Timestamp {
            date_word: 0xfd0016.try_into().unwrap(),
            seconds: 59,
            nanos: 501,
        };
        let result =
            settle_compact(&mut ring, &rates, &[1; 5], &mut cross, [1; 20], Some(time)).unwrap();
        let mut out = input;
        out.extend([
            result.records.len() as u64,
            result.total_payment as u64,
            cross as u64,
        ]);
        if let Some(best) = result.largest {
            assert_eq!(best.user, [1; 20]);
            out.extend([best.asset, best.absolute_notional]);
        }
        for r in result.records {
            out.extend([
                r.asset,
                r.payment as u64,
                r.size as u64,
                r.rate.to_bits(),
                r.notional as u64,
            ]);
        }
        for (k, p) in ring {
            out.extend([k, p.isolated_balance as u64]);
            out.extend(p.funding_accumulators.map(|a| a as u64));
        }
        println!(
            "{}",
            out.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
        );
    }
}
