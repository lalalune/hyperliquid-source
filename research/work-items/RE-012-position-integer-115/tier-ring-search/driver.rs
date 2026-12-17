use std::collections::VecDeque;
use tier_search::{position_tier_search, Row};
fn main() {
    let mut cases = 0;
    let mut split = 0;
    for n in 0..=33 {
        for shift in 0..=n + 3 {
            for repeat in [1, 3, 40] {
                let mut rows = VecDeque::with_capacity(n + 3);
                for _ in 0..n {
                    rows.push_back(Row {
                        key: 0,
                        payload: [0; 8],
                    });
                }
                for _ in 0..shift {
                    if let Some(r) = rows.pop_front() {
                        rows.push_back(r);
                    }
                }
                for (i, r) in rows.iter_mut().enumerate() {
                    r.key = 0x7fff_fff0 + 2 * (i / repeat) as u32;
                }
                let (a, b) = rows.as_slices();
                split += usize::from(!b.is_empty());
                for k in (0x7fff_ffef..=0x8000_0034).chain([0, u32::MAX]) {
                    let expected = if b.first().is_some_and(|r| r.key == k) {
                        Ok(a.len())
                    } else if let Some(i) = rows.iter().rposition(|r| r.key == k) {
                        Ok(i)
                    } else {
                        Err(rows.iter().take_while(|r| r.key < k).count())
                    };
                    assert_eq!(position_tier_search(&rows, &k), expected);
                    cases += 1;
                }
            }
        }
    }
    println!("cases {cases} wrapped fixtures {split}");
}
