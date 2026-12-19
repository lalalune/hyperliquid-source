//! The step `gas_auction_restart` of node #115's begin_block 0x54a9c70
//! (0x54ac215..0x54ac48d) and its timed wrapper 0x422cff0, run from the entry
//! by `research/work-items/RE-008-node115-begin-block-gas-auction-restart/verify.py`;
//! the same segment inlined in 0x54b66b0 and 0x2bdf8f0 gives every line.
//! Each vector gives the argument time words, the three slots in address
//! order (tag.amount.period.last.multiplier.value.fallback, or `-` when
//! absent), then the outcome, the wrapper calls (slot:flag) and the slots
//! after.
use exchange::begin_block::{
    restart_gas_auctions, Bucket, GasAuction, Maintenance, MaintenanceCall,
};
use exchange::clock::ExchangeTime;

const VECTORS: &str = include_str!("data/begin_block_gas_auction_115.tsv");

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap()
}

fn slot(field: &str) -> Option<GasAuction> {
    if field == "-" {
        return None;
    }
    let w: Vec<u64> = field.split('.').map(hex).collect();
    assert_eq!(w.len(), 7);
    assert!(w[0] <= 1, "tag 0 or 1");
    Some(GasAuction {
        amount: (w[0] == 1).then_some(w[1]),
        bucket: Bucket {
            interval_ms: w[2].try_into().unwrap(),
            last_bucket: w[3],
        },
        multiplier: w[4],
        value: w[5],
        fallback: w[6],
    })
}

/// The target clears only the tag word, so a cleared slot keeps its amount
/// word: compare the tag and the other words.
fn same(model: &Option<GasAuction>, field: &str) -> bool {
    match (model, field) {
        (None, "-") => true,
        (Some(m), f) if f != "-" => {
            let w: Vec<u64> = f.split('.').map(hex).collect();
            let tag_ok = match m.amount {
                Some(a) => w[0] == 1 && w[1] == a,
                None => w[0] == 0,
            };
            tag_ok
                && w[2] == m.bucket.interval_ms.get()
                && w[3] == m.bucket.last_bucket
                && w[4] == m.multiplier
                && w[5] == m.value
                && w[6] == m.fallback
        }
        _ => false,
    }
}

#[test]
fn begin_block_gas_auction_vectors_match_node115() {
    let mut count = 0;
    let mut restarted = 0;
    for line in VECTORS.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 12, "{line}");
        let words = [
            hex(f[1]) as u32,
            f[2].parse().unwrap(),
            f[3].parse().unwrap(),
        ];
        let time = ExchangeTime::from_words(words).expect("valid time words");
        let mut slots = [slot(f[4]), slot(f[5]), slot(f[6])];
        let before = slots;
        assert_eq!(f[7], "done", "{}", f[0]);
        let calls = restart_gas_auctions(&mut slots, time);
        let text = calls
            .iter()
            .map(|(i, r)| format!("{i}:{}", u8::from(*r)))
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(if text.is_empty() { "-" } else { &text }, f[8], "{}", f[0]);
        for i in 0..3 {
            assert!(
                same(&slots[i], f[9 + i]),
                "{} slot {i}: {:?} vs {}",
                f[0],
                slots[i],
                f[9 + i]
            );
        }
        // The guard part agrees with the existing Maintenance model.
        let mut plan = Maintenance {
            auctions: before.map(|s| s.map(|s| s.bucket)),
            prune_votes: Bucket {
                interval_ms: 1.try_into().unwrap(),
                last_bucket: u64::MAX,
            },
            reset_oi: vec![],
        };
        let mut seen = vec![];
        plan.advance(time, |what, on| {
            if let MaintenanceCall::GasAuctionRestart(i) = what {
                seen.push((i, on));
            }
        });
        assert_eq!(seen, calls, "{}", f[0]);
        restarted += calls.iter().filter(|c| c.1).count();
        count += 1;
    }
    assert_eq!(count, 40);
    assert_eq!(restarted, 61);
}

#[test]
fn restart_keeps_value_on_overflow_and_clears_amount() {
    let mut a = GasAuction {
        amount: Some(1 << 63),
        bucket: Bucket {
            interval_ms: 1.try_into().unwrap(),
            last_bucket: 0,
        },
        multiplier: 2,
        value: 0x55,
        fallback: 0x99,
    };
    a.restart();
    assert_eq!((a.amount, a.value), (None, 0x55));
    a.restart();
    assert_eq!(a.value, 0x99);
}
