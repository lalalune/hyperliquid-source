//! RE-007 (#3916): replay the node #115 oracle price write loop 0x2d193f0 (with the
//! mark-override pass 0x38bb330) against `clearinghouse::oracle_write::write_prices`.
//!
//! research/work-items/RE-007-i3916-risk-oracle-price-write/emulate.py interprets the #115
//! bytes with tools/x86_115.py and records, per vector, the final rows, the formatter
//! arguments, the issue window at oracle +0x198/+0x1a4, the 0x162a290 call and any panic.
use clearinghouse::oracle_write::{
    clamp_mark, display_asset, within_daily_band, write_prices, Guard, IssueWindow, PerpMeta,
    PriceNote, PriceRow, PriceSlot, Stamp, Update, WritePanic,
};
use std::collections::{BTreeMap, BTreeSet};

const VECTORS: &str =
    include_str!("../../../research/work-items/RE-007-i3916-risk-oracle-price-write/vectors.tsv");
const DAY0: Stamp = [0xF6401A, 0, 0];
const NOW: Stamp = [0xF64ABA, 3723, 5];

fn pairs(field: &str) -> Vec<(u64, u64)> {
    if field.is_empty() || field == "-" {
        return vec![];
    }
    field
        .split(',')
        .map(|e| {
            let (a, b) = e.split_once(':').unwrap();
            (a.parse().unwrap(), b.parse().unwrap())
        })
        .collect()
}

fn note_text(n: &PriceNote) -> String {
    let hex = |v: &[f64]| {
        v.iter()
            .map(|x| format!("{:016x}", x.to_bits()))
            .collect::<Vec<_>>()
            .join(",")
    };
    match *n {
        PriceNote::MovedTooFar {
            asset,
            kind,
            previous,
            new,
            daily,
        } => {
            format!("far/{asset}/{kind}/{}", hex(&[previous, new, daily]))
        }
        PriceNote::Clamped {
            asset,
            kind,
            previous,
            new,
            clamped,
            daily,
        } => {
            format!(
                "clamped/{asset}/{kind}/{}",
                hex(&[previous, new, clamped, daily])
            )
        }
    }
}

#[test]
fn every_vector_matches_115() {
    let mut lines = VECTORS.lines();
    let header: Vec<&str> = lines.next().unwrap().split('\t').collect();
    let mut count = 0;
    let mut panics = 0;
    let mut notes = 0;
    for line in lines {
        let f: BTreeMap<&str, &str> = header.iter().copied().zip(line.split('\t')).collect();
        let id = f["id"];
        let exempt: BTreeSet<u64> = if f["exempt"] == "-" {
            BTreeSet::new()
        } else {
            f["exempt"].split(',').map(|a| a.parse().unwrap()).collect()
        };
        let held: BTreeSet<(u8, u64)> = pairs(f["held"])
            .into_iter()
            .map(|(k, a)| (k as u8, a))
            .collect();
        let factor: u64 = f["factor"].parse().unwrap();
        let guard = match f["band"] {
            "absent" => Guard::Absent { held },
            "noexempt" => Guard::Checked {
                factor,
                exempt: None,
            },
            "check" => Guard::Checked {
                factor,
                exempt: Some(exempt),
            },
            other => panic!("{id}: band {other}"),
        };
        let sz: Vec<u8> = f["sz"].split(',').map(|s| s.parse().unwrap()).collect();
        let mut rows: Vec<PriceRow> = f["init"]
            .split(';')
            .map(|row| {
                let slots: Vec<PriceSlot> = pairs(row)
                    .into_iter()
                    .map(|(px, daily_px)| PriceSlot {
                        px,
                        daily_px,
                        time: DAY0,
                    })
                    .collect();
                [slots[0], slots[1], slots[2]]
            })
            .collect();
        let lists: Vec<Vec<(u64, u64)>> = f["lists"].split('|').map(pairs).collect();
        let out: BTreeMap<(u8, u64, u64), u64> = if f["out"] == "-" {
            BTreeMap::new()
        } else {
            f["out"]
                .split(',')
                .map(|e| {
                    let w: Vec<u64> = e.split(':').map(|x| x.parse().unwrap()).collect();
                    ((w[0] as u8, w[1], w[2]), w[3])
                })
                .collect()
        };
        let overrides = pairs(f["override"]);
        let (first, last) = f["window"].split_once(':').unwrap();
        let (first, last): (u32, u32) = (first.parse().unwrap(), last.parse().unwrap());
        let mut window = IssueWindow {
            first: if first == 0 { [0; 3] } else { [first, 1, 2] },
            last: if last == 0 { [0; 3] } else { [last, 3, 4] },
        };
        let update = Update {
            lists: [&lists[0], &lists[1], &lists[2]],
            guard: &guard,
            mark_override: &overrides,
            meta: PerpMeta {
                dex: f["dex"].parse().unwrap(),
                sz_decimals: &sz,
            },
            time: NOW,
            pending_messages: f["pre"].parse().unwrap(),
        };
        let result = write_prices(&mut rows, &mut window, &update, |kind, asset, px| {
            *out.get(&(kind, asset, px)).unwrap_or(&px)
        });
        let status = match &result {
            Ok(_) => "ok".to_string(),
            Err(WritePanic::PerpMeta163) => "panic perp_meta.rs:163:38".to_string(),
            Err(WritePanic::PerpMeta287) => "panic perp_meta.rs:287:28".to_string(),
        };
        assert_eq!(status, f["status"], "{id}: status");
        let got_rows = rows
            .iter()
            .map(|row| {
                row.iter()
                    .map(|s| {
                        assert!(s.time == NOW || s.time == DAY0, "{id}: stamp {:?}", s.time);
                        format!("{}:{}", s.px, u8::from(s.time == NOW))
                    })
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
            .join(";");
        assert_eq!(got_rows, f["rows"], "{id}: rows");
        if let Ok(outcome) = &result {
            let text = if outcome.notes.is_empty() {
                "-".to_string()
            } else {
                outcome
                    .notes
                    .iter()
                    .map(note_text)
                    .collect::<Vec<_>>()
                    .join(";")
            };
            assert_eq!(text, f["messages"], "{id}: messages");
            notes += outcome.notes.len();
            assert_eq!(
                u8::from(outcome.notified).to_string(),
                f["notify"],
                "{id}: notify"
            );
            let w = format!(
                "{};{}",
                window.first.map(|x| x.to_string()).join(","),
                window.last.map(|x| x.to_string()).join(",")
            );
            assert_eq!(w, f["window_out"], "{id}: window");
        } else {
            panics += 1;
        }
        count += 1;
    }
    assert_eq!((count, panics), (99, 7));
    assert!(notes >= 40);
}

#[test]
fn band_edges_are_inclusive_and_nan_passes() {
    assert!(within_daily_band(100, 1000, 10));
    assert!(within_daily_band(10_000, 1000, 10));
    assert!(!within_daily_band(99, 1000, 10));
    assert!(!within_daily_band(10_001, 1000, 10));
    assert!(within_daily_band(0, 0, 10));
    assert!(!within_daily_band(7, 0, 10));
    assert!(!within_daily_band(1000, 1000, 0));
    assert!(within_daily_band(0, 0, 0));
}

#[test]
fn mark_clamp_limits_and_floor_of_one() {
    assert_eq!(clamp_mark(1000, 1010), None);
    assert_eq!(clamp_mark(1000, 990), None);
    assert_eq!(clamp_mark(1000, 1011), Some(1010));
    assert_eq!(clamp_mark(1000, 5000), Some(1010));
    assert_eq!(clamp_mark(1000, 500), Some(990));
    assert_eq!(clamp_mark(0, 5), Some(1));
    assert_eq!(clamp_mark(0, 0), Some(1));
    assert_eq!(clamp_mark(149, 2000), Some(150));
    assert_eq!(display_asset(9999), 9999);
    assert_eq!(display_asset(10_003), 110_003);
    assert_eq!(display_asset(99_900_000), u32::MAX);
}
