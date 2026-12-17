use node115_spot_mark_codec::{
    DurationEntries::*, DurationField::Mpcg, PriceErrorDuration, PriceKey::*, SpotMarkKind::*,
};
use std::{collections::VecDeque, io::Write};
fn main() {
    let mut out = vec![];
    for n in 0..=65 {
        let rows: Vec<_> = (0..n)
            .map(|i| {
                (
                    Pair(i * 2 + 1, Mark),
                    PriceErrorDuration {
                        err_duration: i as f64,
                        first_err_time: None,
                        last_err_time: None,
                    },
                )
            })
            .collect();
        for mode in 0..3 {
            for j in 0..=2 * n {
                let mut entries = if mode == 0 {
                    Tree(rows.iter().rev().copied().collect())
                } else {
                    let mut deque = VecDeque::with_capacity(rows.len());
                    let pivot = if mode == 1 { 0 } else { rows.len() / 2 };
                    deque.extend(rows[pivot..].iter().copied());
                    for &row in rows[..pivot].iter().rev() {
                        deque.push_front(row);
                    }
                    if mode == 2 && n > 1 {
                        assert!(!deque.as_slices().1.is_empty());
                    }
                    Flat(deque)
                };
                let v = entries.get_or_insert_duration(Pair(j, Mark));
                out.extend_from_slice(&v.err_duration.to_be_bytes());
                v.err_duration = -1.;
                out.push(matches!(entries, Tree(_)) as u8);

                entries.append_field(&mut out, Mpcg, false).unwrap();
            }
        }
    }
    std::io::stdout().write_all(&out).unwrap();
}
