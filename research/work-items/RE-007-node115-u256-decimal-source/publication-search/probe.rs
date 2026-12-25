#[allow(dead_code)]
#[path = "../../../../src/node115-u256-decimal-scale/src/lib.rs"]
mod scale;
use scale::{DatedRow, ScaledRow};
use std::{collections::VecDeque, hint::black_box};

fn locate<'a, F: FnMut(&'a DatedRow) -> std::cmp::Ordering>(
    rows: &'a VecDeque<DatedRow>,
    cmp: F,
) -> Result<usize, usize> {
    let search: fn(&'a VecDeque<DatedRow>, F) -> Result<usize, usize> = VecDeque::binary_search_by;
    black_box(search)(rows, cmp)
}

fn main() {
    check_layout();
    let mut rows = VecDeque::with_capacity(80);
    let value = ScaledRow {
        amount: 17,
        forwarded: 5,
        adjusted: 3,
        flag: 1,
    };
    let insert: fn(&mut VecDeque<DatedRow>, usize, DatedRow) = VecDeque::insert;
    for i in 0..80 {
        black_box(insert)(
            &mut rows,
            i,
            DatedRow {
                date: 2 * i as i32 - 100,
                row: value,
            },
        );
    }
    for _ in 0..31 {
        rows.pop_front();
    }
    for date in (60..100).step_by(2) {
        rows.push_back(DatedRow { date, row: value });
    }
    assert_eq!(rows.as_slices().1.len(), 19);
    for key in (-40..=101).chain([i32::MIN, i32::MAX]) {
        let index = rows.iter().take_while(|row| row.date < key).count();
        let hit = rows.get(index).is_some_and(|row| row.date == key);
        let result = locate(&rows, |row| row.date.cmp(&key));
        assert_eq!(result, if hit { Ok(index) } else { Err(index) });
    }
    println!("144 signed queries matched across 50+19 rows");
}

fn check_layout() {
    use scale::Publications;
    let row = ScaledRow {
        amount: 1,
        forwarded: 2,
        adjusted: 3,
        flag: 1,
    };
    let mut cases = 0;
    let mut ties = 0;
    for len in [0, 1, 2, 3, 30, 31, 32, 62, 63] {
        for head in 0..64 {
            for at in 0..=len {
                let mut q = VecDeque::with_capacity(64);
                for _ in 0..head {
                    q.push_back(DatedRow { date: 0, row });
                    q.pop_front();
                }
                for i in 0..len {
                    q.push_back(DatedRow {
                        date: 2 * i as i32,
                        row,
                    });
                }
                let mut map = Publications::Ring(q);
                assert_eq!(map.publish((2 * at as i32 - 1) as u32, row), None);
                let Publications::Ring(out) = map else {
                    panic!()
                };
                let next = if len - at >= at {
                    (head + 63) % 64
                } else {
                    head
                };
                let (left, right) = out.as_slices();
                assert_eq!(left.len(), (len + 1).min(64 - next));
                assert_eq!(right.len(), len + 1 - left.len());
                assert_eq!(out[at].date, 2 * at as i32 - 1);
                cases += 1;
                ties += usize::from(len - at == at);
            }
        }
    }
    println!("{cases} physical split cases including {ties} equal-distance insertions");
}
