//! Ownership/layout model for the two node #115 L4 snapshot selectors.
#![forbid(unsafe_code)]

#[path = "../../../src/node115-db/src/snapshot.rs"]
pub mod snapshot;

use snapshot::Record;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Extended(Record, u64);

pub type Key = [u8; 20];
pub type Input = (Key, Extended);

#[repr(u64)]
pub enum Entry<T> {
    Keyed((Key, T)),
    Plain(T),
}

#[inline(never)]
pub fn convert<T>(rows: Vec<Input>, with_key: bool, project: fn(Extended) -> T) -> Vec<Entry<T>> {
    rows.into_iter()
        .map(|(key, row)| {
            if with_key {
                Entry::Keyed((key, project(row)))
            } else {
                Entry::Plain(project(row))
            }
        })
        .collect()
}

fn main() {
    black_box(convert(
        black_box(Vec::new()),
        black_box(true),
        black_box(std::convert::identity::<Extended> as fn(Extended) -> Extended),
    ));
    black_box(convert(
        black_box(Vec::new()),
        black_box(true),
        black_box((|e: Extended| e.0) as fn(Extended) -> Record),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    fn rows() -> Vec<Input> {
        let mut data = Vec::with_capacity(7);
        for n in 1..=3 {
            let record = Record {
                first: vec![n, n + 1],
                children: vec![Record::default()],
                ..Record::default()
            };
            data.push(([n; 20], Extended(record, u64::from(n) + 10)));
        }
        data
    }

    #[test]
    fn layouts() {
        assert_eq!(size_of::<Input>(), 200);
        assert_eq!(size_of::<Extended>(), 176);
        assert_eq!(size_of::<Record>(), 168);
        assert_eq!(size_of::<Entry<Record>>(), 200);
        assert_eq!(size_of::<Entry<Extended>>(), 208);
        let input = rows();
        let base = input.as_ptr().addr();
        assert_eq!(std::ptr::from_ref(&input[0].0).addr(), base);
        assert_eq!(std::ptr::from_ref(&input[0].1).addr() - base, 24);
    }

    #[test]
    fn order_layout_tags_and_buffer_ownership() {
        for flag in [false, true] {
            let input = rows();
            let (ptr, cap) = (input.as_ptr().addr(), input.capacity());
            let narrow = convert(input, flag, |row| row.0);
            assert_eq!((narrow.as_ptr().addr(), narrow.capacity()), (ptr, cap));
            let input = rows();
            let ptr = input.as_ptr().addr();
            let wide = convert(input, flag, std::convert::identity);
            assert_ne!(wide.as_ptr().addr(), ptr);
            assert_eq!((narrow.len(), wide.len(), wide.capacity()), (3, 3, 3));
            for (i, (short, long)) in narrow.iter().zip(&wide).enumerate() {
                let n = i as u8 + 1;
                let (record, extended) = match (short, long) {
                    (Entry::Keyed((a, r)), Entry::Keyed((b, e))) if flag => {
                        assert_eq!((*a, *b), ([n; 20], [n; 20]));
                        assert_eq!(
                            std::ptr::from_ref(a).addr() - std::ptr::from_ref(short).addr(),
                            8
                        );
                        assert_eq!(
                            std::ptr::from_ref(b).addr() - std::ptr::from_ref(long).addr(),
                            8
                        );
                        (r, e)
                    }
                    (Entry::Plain(r), Entry::Plain(e)) if !flag => (r, e),
                    _ => panic!("selector flags disagree"),
                };
                let offset = if flag { 32 } else { 8 };
                assert_eq!(
                    std::ptr::from_ref(record).addr() - std::ptr::from_ref(short).addr(),
                    offset
                );
                assert_eq!(
                    std::ptr::from_ref(extended).addr() - std::ptr::from_ref(long).addr(),
                    offset
                );
                assert_eq!(record.first, [n, n + 1]);
                assert_eq!(extended.0.first, record.first);
                assert_eq!(extended.1, u64::from(n) + 10);
                assert_eq!(record.children.len(), 1);
            }
        }
    }

    #[test]
    fn empty_and_projection_unwind() {
        for flag in [false, true] {
            assert!(convert(Vec::new(), flag, |r| r.0).is_empty());
            assert!(convert(Vec::new(), flag, std::convert::identity).is_empty());
            let narrow = std::panic::catch_unwind(|| {
                convert(rows(), flag, |r| {
                    assert_ne!(r.1, 12);
                    r.0
                })
            });
            let wide = std::panic::catch_unwind(|| {
                convert(rows(), flag, |r| {
                    assert_ne!(r.1, 12);
                    r
                })
            });
            assert!(narrow.is_err() && wide.is_err());
        }
    }
}
