use exchange::begin_block::{Bucket, MainOracleGuard, Maintenance, MaintenanceCall};
use exchange::clock::ExchangeTime;

fn time(words: &mut impl Iterator<Item = u64>) -> ExchangeTime {
    ExchangeTime::from_words(std::array::from_fn(|_| {
        words.next().unwrap().try_into().unwrap()
    }))
    .unwrap()
}

fn bucket(words: &mut impl Iterator<Item = u64>) -> Bucket {
    Bucket {
        interval_ms: words.next().unwrap().try_into().unwrap(),
        last_bucket: words.next().unwrap(),
    }
}

pub fn run(op: &str, mut w: impl Iterator<Item = u64>) {
    if op == "oracle" {
        let tag = w.next().unwrap();
        let delay = f64::from_bits(w.next().unwrap());
        let mut guard = MainOracleGuard {
            delay_seconds: (tag == 1).then_some(delay),
            activation_time: time(&mut w),
            activation_counter: w.next().unwrap(),
            base_counter: w.next().unwrap(),
            bucket: bucket(&mut w),
        };
        let owner = time(&mut w);
        let arg = time(&mut w);
        let current = w.next().unwrap();
        let count = w.next().unwrap();
        let updated = time(&mut w);
        let result = match guard.advance(owner, arg, current, (count > 0).then_some(updated)) {
            Ok(false) => "0",
            Ok(true) => "1",
            Err(_) => "error",
        };
        println!("{result} {}", guard.bucket.last_bucket);
    } else {
        let arg = time(&mut w);
        let n = w.next().unwrap();
        let mut original = Vec::new();
        let mut guard = || {
            let tag = w.next().unwrap();
            let b = bucket(&mut w);
            original.push(b);
            (tag != 2).then_some(b)
        };
        let mut plan = Maintenance {
            auctions: std::array::from_fn(|_| guard()),
            prune_votes: guard().unwrap(),
            reset_oi: (0..n).map(|_| guard()).collect(),
        };
        let mut events = Vec::new();
        plan.advance(arg, |call, flag| {
            let index = match call {
                MaintenanceCall::GasAuctionRestart(i) => i,
                MaintenanceCall::PruneExpiredVotes => 3,
                MaintenanceCall::ResetRecentOis(pdi) => pdi.0 + 4,
            };
            events.push(format!("{index}={}", flag as u8));
        });
        for (after, before) in plan
            .auctions
            .into_iter()
            .chain([Some(plan.prune_votes)])
            .chain(plan.reset_oi)
            .zip(original)
        {
            events.push(after.unwrap_or(before).last_bucket.to_string());
        }
        println!("{}", events.join(" "));
    }
    assert!(w.next().is_none());
}
