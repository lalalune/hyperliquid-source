//! The first perp dex lookup (0x54ac702..0x54ac7f8) and the spot period gate
//! (0x54acdf4..0x54acee6) of node #115's begin_block 0x54a9c70, run from its
//! entry by
//! `research/work-items/RE-008-node115-begin-block-spot-period-gate/verify.py`
//! (the same lines come from copy 0x54b66b0 and driver 0x2bdf8f0).
//! Each vector gives the chain byte, the previous and current times, the dex
//! count and the first dex's time, then the outcome, the add_days calls whose
//! result the target discards, and the spot step call.
use exchange::begin_block::spot_period_step_due;
use l1_shared::daycount_date::node115_date_from_ce_days;

const VECTORS: &str = include_str!("data/begin_block_spot_period_gate_115.tsv");

fn time(field: &str) -> [u32; 3] {
    let mut it = field.split('.');
    let date = u32::from_str_radix(it.next().unwrap(), 16).unwrap();
    let seconds = it.next().unwrap().parse().unwrap();
    let nanos = it.next().unwrap().parse().unwrap();
    [date, seconds, nanos]
}

/// Day count of a packed date (year << 13 | ordinal << 4 | flags).
fn ce_day(date: i32) -> i32 {
    let y = (date >> 13) - 1;
    365 * y + y.div_euclid(4) - y.div_euclid(100) + y.div_euclid(400) + ((date >> 4) & 511)
}

#[test]
fn spot_period_gate_matches_node115() {
    let mut seen = [0usize; 3];
    for line in VECTORS.lines() {
        let f: Vec<&str> = line.split('\t').collect();
        assert_eq!(f.len(), 9, "{line}");
        let chain: u8 = f[1].parse().unwrap();
        let (previous, now, dex) = (time(f[2]), time(f[3]), time(f[5]));
        let dexes = f[4] == "1";
        if !dexes {
            assert_eq!(f[6], "no-dex", "{line}");
            assert_eq!((f[7], f[8]), ("-", "-"), "{line}");
            seen[2] += 1;
            continue;
        }
        let due = spot_period_step_due(chain, previous, now);
        assert_eq!(f[6], if due { "spot" } else { "skip" }, "{line}");
        let call = format!("{chain}:{:x}.{}.{}", now[0], now[1], now[2]);
        assert_eq!(f[8], if due { call.as_str() } else { "-" }, "{line}");
        seen[due as usize] += 1;
        // The discarded lookup: first dex time + 30 s, add_days on its date.
        let days = (u64::from(dex[1]) + 30) / 86_400;
        let result = node115_date_from_ce_days(ce_day(dex[0] as i32) + days as i32);
        assert_eq!(f[7], format!("{:x}:{days}>{result:x}", dex[0]), "{line}");
    }
    assert_eq!(seen, [47, 26, 2]);
}

#[test]
fn testnet_compares_minute_of_day_only() {
    let t = |date: u32, seconds: u32| [date, seconds, 0];
    // a different day at the same minute is not due on Testnet
    assert!(!spot_period_step_due(2, t(1, 3600 * 5 + 61), t(9, 3600 * 5 + 119)));
    assert!(spot_period_step_due(0, t(1, 3600 * 5 + 61), t(9, 3600 * 5 + 119)));
    // seconds past the day still count hours: 90000 s is minute 1500
    assert!(spot_period_step_due(2, t(0, 90_000), t(0, 3_600)));
    // dates compare as signed words
    assert!(spot_period_step_due(3, t(0xfffe_0015, 0), t(0xfd_0016, 0)));
}
