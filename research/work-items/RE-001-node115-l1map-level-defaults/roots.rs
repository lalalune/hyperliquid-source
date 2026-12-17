// MIT. Layout witnesses for three node #115 L1Map entry sites.
#![allow(dead_code)]
#![forbid(unsafe_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
use base::{Entry, L1Map, VacantEntry};
use std::{collections::VecDeque, hint::black_box, num::NonZeroI64};

type Key = NonZeroI64;
#[derive(Default)]
pub struct Level {
    head: Option<usize>,
    tail: Option<usize>,
    priorities: L1Map<(u32, u64), usize>,
    ring: VecDeque<[u64; 4]>,
    cached: Option<usize>,
    total: u64,
    count: u64,
}

// The extra insertion users give rustc a reason to share out-of-line helpers.
pub static DEFAULT: fn(Entry<'static, Key, Level>) -> &'static mut Level = Entry::or_default;
pub fn insert_level(e: Entry<'_, Key, Level>, d: Level) {
    black_box(e.or_insert(d));
}
pub fn vacant_level(e: VacantEntry<'_, Key, Level>, d: Level) {
    black_box(e.insert(d));
}

type Addr = [u8; 20];
#[repr(C)]
pub struct Data((u64, u64), Vec<u64>);
pub struct Row(Addr, Addr, u64, u64, u64, Data);
#[repr(C)]
pub struct State([u64; 8], u64);
impl State {
    fn next(&mut self) -> u64 {
        let n = self.1;
        self.1 = n.saturating_add(1);
        n
    }
}
pub fn lazy<'a>(
    e: Entry<'a, Addr, Row>,
    s: &mut State,
    a: &Addr,
    b: &Addr,
    c: &(u64, u64),
) -> &'a mut Row {
    apply(e, || {
        let n = s.next();
        Row(*a, *b, n, 0, 0, Data(*c, Vec::new()))
    })
}
pub fn insert_row(e: Entry<'_, Addr, Row>, d: Row) {
    black_box(e.or_insert(d));
}
pub fn vacant_row(e: VacantEntry<'_, Addr, Row>, d: Row) {
    black_box(e.insert(d));
}

// Take the address of the monomorphized method to preserve its standalone body.
fn apply<'a, F: FnOnce() -> Row>(e: Entry<'a, Addr, Row>, f: F) -> &'a mut Row {
    black_box(
        Entry::<'a, Addr, Row>::or_insert_with::<F> as fn(Entry<'a, Addr, Row>, F) -> &'a mut Row,
    )(e, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    #[test]
    fn offsets() {
        assert_eq!(size_of::<(Key, Level)>(), 136);
        assert_eq!(
            [
                offset_of!(Level, head),
                offset_of!(Level, tail),
                offset_of!(Level, cached),
                offset_of!(Level, ring),
                offset_of!(Level, priorities),
                offset_of!(Level, total)
            ],
            [0, 16, 32, 48, 80, 112]
        );
        assert_eq!(size_of::<Row>(), 104);
        assert_eq!(size_of::<(Addr, Row)>(), 128);
        assert_eq!(
            [
                offset_of!(Row, 0),
                offset_of!(Row, 1),
                offset_of!(Row, 2),
                offset_of!(Row, 5)
            ],
            [64, 84, 40, 0]
        );
    }
    #[test]
    fn vacant_saturates_and_occupied_skips() {
        let mut s = State([0; 8], u64::MAX - 1);
        let mut m = L1Map::new();
        for i in 0..2 {
            let r = lazy(m.entry([i; 20]), &mut s, &[1; 20], &[2; 20], &(3, 4));
            assert_eq!(r.2, u64::MAX - 1 + i as u64);
            assert_eq!(s.1, u64::MAX);
            assert_eq!(
                (r.0, r.1, r.3, r.4, r.5.0),
                ([1; 20], [2; 20], 0, 0, (3, 4))
            );
            assert!(r.5.1.is_empty());
        }
        s.1 = 0;
        assert_eq!(
            lazy(m.entry([0; 20]), &mut s, &[0; 20], &[0; 20], &(0, 0)).2,
            u64::MAX - 1
        );
        assert_eq!(s.1, 0);
    }
    #[test]
    fn default_in_both_stores() {
        let mut m = L1Map::new();
        for i in 1..=70 {
            let level: &mut Level = m.entry(Key::new(i).unwrap()).or_default();
            assert!(level.ring.is_empty() && level.priorities.is_empty());
            assert_eq!(
                (
                    level.head,
                    level.tail,
                    level.cached,
                    [level.total, level.count]
                ),
                (None, None, None, [0; 2])
            );
            level.cached = Some(i as usize);
        }
        assert!(matches!(m, L1Map::Large(_)));
        assert_eq!(m.entry(Key::new(1).unwrap()).or_default().cached, Some(1));
    }
    #[test]
    #[should_panic(expected = "Out of bounds access")]
    fn occupied_at_len() {
        let mut map = VecDeque::<(Key, Level)>::new();
        Entry::Occupied(base::OccupiedEntry::Small {
            map: &mut map,
            idx: 0,
        })
        .or_default();
    }
}
