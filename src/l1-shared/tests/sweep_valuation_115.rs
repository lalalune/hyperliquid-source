//! Replays the tag 0, 1 and 4 vectors that
//! `research/work-items/RE-001-i3914-l1-shared-ownership-dispatch-tags/verify.py` ran through node #115
//! `0x2c32960` (static interpretation of the target bytes; the node never ran).

use l1_shared::sweep_valuation::{scale, tag0, tag1, tag4, SweepPanic, SCALED_LIMIT};

fn rate(hex: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(hex, 16).unwrap())
}

/// Target rows print results as u64 and the diagnostic count only for returned values.
fn outcome<T: Into<i128>>(r: Result<(T, u32), SweepPanic>) -> (String, String) {
    match r {
        Ok((v, d)) => (format!("{}", v.into() as u128 & u64::MAX as u128), d.to_string()),
        Err(SweepPanic::NegOverflow) => ("panic:neg".into(), "-".into()),
        Err(SweepPanic::Unwrap | SweepPanic::NoClearinghouse) => ("panic:unwrap".into(), "-".into()),
        Err(SweepPanic::NoTokenRow) => ("panic:row".into(), "-".into()),
    }
}

#[test]
fn target_vectors() {
    let text = include_str!("sweep_valuation_vectors.tsv");
    let mut per_tag = [0usize; 5];
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        assert_eq!(cols.len(), 4, "{line}");
        let tag: usize = cols[0].parse().unwrap();
        let got = match tag {
            0 => {
                let rows: Vec<(i64, f64)> = cols[1]
                    .split(',')
                    .filter(|s| !s.is_empty())
                    .map(|s| {
                        let (v, r) = s.split_once(':').unwrap();
                        (v.parse().unwrap(), rate(r))
                    })
                    .collect();
                outcome(tag0(&rows).map(|r| (r.value, r.diagnostics)))
            }
            1 => outcome(tag1(cols[1].parse().unwrap()).map(|v| (v, 0))),
            4 => {
                let parts: Vec<&str> = cols[1].split(';').collect();
                let values: Vec<u64> =
                    parts[2].split(',').filter(|s| !s.is_empty()).map(|s| s.parse().unwrap()).collect();
                let r = tag4(parts[0].parse().unwrap(), &values, rate(parts[1]));
                if parts[0] == "0" {
                    assert_eq!(r, Err(SweepPanic::NoClearinghouse));
                }
                outcome(r.map(|r| (r.value, r.diagnostics)))
            }
            _ => panic!("tag {tag}"),
        };
        assert_eq!(got, (cols[2].to_string(), cols[3].to_string()), "{line}");
        per_tag[tag] += 1;
    }
    assert_eq!(per_tag, [547, 66, 0, 0, 509]);
}

#[test]
fn scale_boundaries() {
    assert_eq!(scale(SCALED_LIMIT + 1, 1.0), Ok(SCALED_LIMIT));
    assert_eq!(scale(i64::MAX, -1.0), Err(SweepPanic::NegOverflow));
    assert_eq!(scale(5, f64::INFINITY), Ok(0));
    assert_eq!(scale(5, f64::NAN), Ok(0));
    assert_eq!(scale(-7, 1.0), Ok(-7));
}
