//! The first two timed phases of node #115's begin_block 0x54a9c70, run from
//! its entry by `research/work-items/RE-008-node115-begin-block-funding-guards/guards.py`.
//! Each vector gives the exchange time words, the phase's period and last
//! bucket, whether the target entered the phase and the last bucket it left.
use exchange::{begin_block::Bucket, bole_liquidation::BeginBlockPhase, clock::ExchangeTime};
use std::num::NonZeroU64;

const VECTORS: &str = include_str!("data/begin_block_guards_115.tsv");
/// The wide exchange layout of 0x54a9c70 and the engine copy
/// (RE-006-node115-engine-copy) moves these fields by 0xb70 from 0x2bdf8f0.
const WIDE: usize = 0xb70;

fn run(vectors: &str) -> (usize, Vec<String>) {
    let mut failed = vec![];
    let mut count = 0;
    for line in vectors.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let int = |i: usize| f[i].parse::<u64>().unwrap();
        let phase = match f[0] {
            "distribute_funding" => BeginBlockPhase::DistributeFunding,
            "update_funding_rates" => BeginBlockPhase::UpdateFundingRates,
            other => panic!("phase {other}"),
        };
        let offset = phase.bucket_offset() + WIDE;
        assert_eq!(
            offset,
            [0x4cc8, 0x4cd8][usize::from(phase == BeginBlockPhase::UpdateFundingRates)]
        );
        let date = u32::from_str_radix(f[1].trim_start_matches("0x"), 16).unwrap();
        let time = ExchangeTime::from_words([date, int(2) as u32, int(3) as u32]).expect(line);
        let mut bucket = Bucket {
            interval_ms: NonZeroU64::new(int(4)).unwrap(),
            last_bucket: int(5),
        };
        let ran = bucket.advance(time.unix_millis());
        let got = format!("{} {}", u8::from(ran), bucket.last_bucket);
        let want = format!("{} {}", f[6], f[7]);
        if got != want {
            failed.push(format!("{line}: rust {got}"));
        }
        count += 1;
    }
    (count, failed)
}

#[test]
fn funding_phase_guards_match_the_target() {
    let (count, failed) = run(VECTORS);
    assert_eq!(count, 294);
    assert!(failed.is_empty(), "{failed:#?}");
}

#[test]
fn edited_guard_vectors_are_detected() {
    for (from, to) in [(" 1 1704110400\n", " 1 1704110401\n"), (" 0 1704110401\n", " 1 1704110401\n")] {
        assert!(VECTORS.contains(from), "{from}");
        let (_, failed) = run(&VECTORS.replacen(from, to, 1));
        assert_eq!(failed.len(), 1, "{from}");
    }
}
