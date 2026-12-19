//! RE-007 (#3916): replay the node #115 daily-price roll of begin_block against
//! `clearinghouse::oracle_write::roll_daily`.
//!
//! research/work-items/RE-007-i3916-risk-oracle-daily-roll/emulate.py interprets the #115
//! bytes with tools/x86_115.py:
//! * `vectors.tsv`: the roll slice of each begin_block copy (0x2bdf8f0, 0x54b66b0, 0x54a9c70)
//!   on one state per row (packed dates at +0x6c and +0x60, perp dexes and their row counts);
//! * `sequences.tsv`: block sequences through State::begin_block 0x2bdf270 (clock update and
//!   bucket gate, live) and then, when the body is due, the roll slice of 0x2bdf8f0.
use clearinghouse::oracle_write::{roll_daily, PriceRow, PriceSlot};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-007-i3916-risk-oracle-daily-roll/vectors.tsv");
const SEQUENCES: &str =
    include_str!("../../../research/work-items/RE-007-i3916-risk-oracle-daily-roll/sequences.tsv");

/// emulate.py `row_word`: initial word `w` (0..11) of row `r` of dex `d`.
fn row_word(d: usize, r: usize, w: usize) -> u64 {
    0x1000_0000_0000 * (d as u64 + 1) + 0x100 * (r as u64 + 1) + w as u64 + 1
}

/// emulate.py `px_word`: the price every slot holds before block `b`.
fn px_word(b: usize, d: usize, r: usize, k: usize) -> u64 {
    1_000_000 * (b as u64 + 1) + 10_000 * (d as u64 + 1) + 100 * (r as u64 + 1) + k as u64
}

fn initial_rows(counts: &[usize]) -> Vec<Vec<PriceRow>> {
    counts
        .iter()
        .enumerate()
        .map(|(d, &n)| {
            (0..n)
                .map(|r| {
                    let slot = |k: usize| PriceSlot {
                        px: row_word(d, r, 4 * k),
                        daily_px: row_word(d, r, 4 * k + 1),
                        time: [
                            row_word(d, r, 4 * k + 2) as u32,
                            0,
                            row_word(d, r, 4 * k + 3) as u32,
                        ],
                    };
                    [slot(0), slot(1), slot(2)]
                })
                .collect()
        })
        .collect()
}

#[test]
fn roll_slice_vectors_replay() {
    let mut lines = VECTORS.lines();
    assert_eq!(
        lines.next().unwrap(),
        "name\tcopy\tlast\ttoday\trows\trolled\tcopied\tstray\tdigest"
    );
    let mut n = 0;
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        let (last, today): (i32, i32) = (f[2].parse().unwrap(), f[3].parse().unwrap());
        let counts: Vec<usize> = if f[4] == "-" {
            vec![]
        } else {
            f[4].split(',').map(|x| x.parse().unwrap()).collect()
        };
        let before = initial_rows(&counts);
        let mut rows = before.clone();
        let ran = roll_daily(last, today, &mut rows);
        // The target changed no byte outside the daily words (stray = 0).
        assert_eq!(f[7], "0", "{}", f[0]);
        let copied = rows
            .iter()
            .flatten()
            .flatten()
            .filter(|s| s.daily_px == s.px)
            .count();
        assert_eq!(copied.to_string(), f[6], "{} {}", f[0], f[1]);
        match f[5] {
            "1" => assert!(ran, "{}", f[0]),
            "0" => {
                assert!(!ran, "{}", f[0]);
                assert_eq!(rows, before, "{}", f[0]);
            }
            "-" => assert_eq!(counts.iter().sum::<usize>(), 0, "{}", f[0]),
            other => panic!("unexpected rolled value {other}"),
        }
        for (a, b) in rows.iter().flatten().zip(before.iter().flatten()) {
            for k in 0..3 {
                assert_eq!((a[k].px, a[k].time), (b[k].px, b[k].time), "{}", f[0]);
            }
        }
        n += 1;
    }
    assert_eq!(n, 108);
}

type Clock = (i32, u32, u32);

fn clock(field: &str) -> Clock {
    let p: Vec<i64> = field.split(':').map(|x| x.parse().unwrap()).collect();
    (p[0] as i32, p[1] as u32, p[2] as u32)
}

/// Unix milliseconds of a packed chrono date and time, floored at zero, as 0x2bdf342..0x2bdf3e8
/// computes them (the same formula as `node115_abci::state::BeginBlockGuard::advance`).
fn millis(t: Clock) -> u64 {
    let years = i64::from(t.0 >> 13) - 1;
    let ordinal = i64::from((t.0 as u32 >> 4) & 0x1ff);
    let days =
        365 * years + years.div_euclid(4) - years.div_euclid(100) + years.div_euclid(400) + ordinal
            - 719_163;
    let secs = days * 86_400 + i64::from(t.1);
    (secs * 1_000 + i64::from(t.2 / 1_000_000)).max(0) as u64
}

fn daily_text(rows: &[Vec<PriceRow>]) -> String {
    rows.iter()
        .map(|d| {
            d.iter()
                .map(|r| {
                    r.iter()
                        .map(|s| s.daily_px.to_string())
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .collect::<Vec<_>>()
                .join(";")
        })
        .collect::<Vec<_>>()
        .join("|")
}

#[test]
fn block_sequences_replay() {
    let mut lines = SEQUENCES.lines();
    assert_eq!(
        lines.next().unwrap(),
        "name\tperiod\tblock\ttime\tbody\tcur\tprev\tlast_bucket\tdaily"
    );
    let (mut cur, mut prev, mut last, mut period) = ((0, 0, 0), (0, 0, 0), 0u64, 1u64);
    let mut rows: Vec<Vec<PriceRow>> = vec![];
    let (mut blocks, mut bodies, mut rolls) = (0, 0, 0);
    for line in lines {
        let f: Vec<&str> = line.split('\t').collect();
        if f[2] == "init" {
            cur = clock(f[5]);
            prev = clock(f[6]);
            last = f[7].parse().unwrap();
            period = f[1].parse().unwrap();
            let counts: Vec<usize> = f[8]
                .split('|')
                .map(|d| {
                    if d.is_empty() {
                        0
                    } else {
                        d.split(';').count()
                    }
                })
                .collect();
            rows = initial_rows(&counts);
            assert_eq!(daily_text(&rows), f[8], "{}", f[0]);
            continue;
        }
        let b: usize = f[2].parse().unwrap();
        for (d, dex) in rows.iter_mut().enumerate() {
            for (r, row) in dex.iter_mut().enumerate() {
                for (k, slot) in row.iter_mut().enumerate() {
                    slot.px = px_word(b, d, r, k);
                }
            }
        }
        let t = clock(f[3]);
        // 0x2bdf29e..0x2bdf2db: a strictly later time moves cur into prev.
        if t > cur {
            prev = cur;
            cur = t;
        }
        // 0x2bdf342..0x2bdf47c: the body runs only when the argument time's bucket advanced.
        let bucket = millis(t) / period;
        let body = bucket > last;
        if body {
            last = bucket;
            bodies += 1;
            if roll_daily(prev.0, cur.0, &mut rows) {
                rolls += 1;
            }
        }
        assert_eq!(f[4], if body { "1" } else { "0" }, "{} block {b}", f[0]);
        assert_eq!(
            (clock(f[5]), clock(f[6])),
            (cur, prev),
            "{} block {b}",
            f[0]
        );
        assert_eq!(f[7].parse::<u64>().unwrap(), last, "{} block {b}", f[0]);
        assert_eq!(daily_text(&rows), f[8], "{} block {b}", f[0]);
        blocks += 1;
    }
    assert_eq!((blocks, bodies, rolls), (22, 16, 6));
}

#[test]
fn roll_compares_signed_words() {
    let mut rows = initial_rows(&[1]);
    assert!(!roll_daily(i32::MAX, i32::MIN, &mut rows));
    assert!(roll_daily(i32::MIN, i32::MAX, &mut rows));
    assert!(!roll_daily(7, 7, &mut rows));
}
