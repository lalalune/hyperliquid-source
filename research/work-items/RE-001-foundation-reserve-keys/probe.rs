// RE-001 #3906. Offline Linux x86-64 compiler probe only.
#![allow(dead_code)]
#[cfg(not(test))]
include!("jem.rs");
mod l1_map;
use l1_map::Iter;
use std::mem::MaybeUninit;

type Opaque<const N: usize> = [MaybeUninit<u64>; N];
type Reserve = Opaque<22>;

#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tag {
    Zero,
    One,
    Absent,
}

// 0x2f0f7a4 can write only the tag. Leave all other words opaque.
#[repr(C)]
struct Payload {
    tag: Tag,
    rest: Opaque<11>,
}

#[repr(C)]
struct Metadata {
    prefix: Opaque<9>,
    tokens: Opaque<57>,
}

#[repr(C)]
struct State {
    #[cfg(not(wrong_offset))]
    prefix: Opaque<206>,
    #[cfg(wrong_offset)]
    prefix: Opaque<205>,
    reserves: Opaque<15>,
}

#[cfg(not(test))]
unsafe extern "Rust" {
    fn classify(tokens: &Opaque<57>, key: u64) -> u8;
    fn build_row(key: u64, reserves: &Opaque<15>, meta: &Metadata) -> Payload;
}

#[cfg(test)]
use tests::{classify, build_row};

#[inline(never)]
fn project(rows: Iter<'_, u64, Reserve>, meta: &Metadata, state: &State) -> Vec<(u64, Payload)> {
    rows.map(|(key, _)| *key)
        .map(|key| unsafe {
            // The classification call is observable even though its return is unused.
            #[cfg(not(skip_class))]
            let _ = classify(&meta.tokens, key);
            (key, build_row(key, &state.reserves, meta))
        })
        .collect()
}

#[inline(never)]
fn reserve<T>(v: &mut Vec<T>, count: usize) {
    v.reserve(count);
}

#[cfg(not(test))]
fn main() {
    use std::hint::black_box;
    black_box(project as fn(_, _, _) -> _);
    black_box(ids as fn(_) -> _);
    // Keep the generic reserve helper shared across different layouts.
    black_box(reserve::<u32> as fn(_, _));
    black_box(reserve::<[u8; 3]> as fn(_, _));
}

#[cfg(test)]
mod tests {
    use super::*;
    use l1_map::L1Map;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::panic::catch_unwind;

    #[derive(Default)]
    struct Trace {
        calls: Vec<(u64, char)>,
        meta: usize,
        state: usize,
        stop: Option<(u64, char)>,
    }

    thread_local! {
        static TRACE: RefCell<Trace> = RefCell::default();
    }

    fn record(key: u64, kind: char, address: usize, meta: Option<usize>) {
        TRACE.with_borrow_mut(|trace| {
            if let Some(p) = meta {
                assert_eq!(trace.meta, p);
                assert_eq!(address, trace.state + 0x670);
            } else {
                assert_eq!(address, trace.meta + 0x48);
            }
            trace.calls.push((key, kind));
            assert_ne!(Some((key, kind)), trace.stop, "callback interrupted");
        });
    }

    // These callbacks are test fixtures. They do not emulate asset or financial logic.
    pub(super) unsafe fn classify(tokens: &Opaque<57>, key: u64) -> u8 {
        record(key, 'c', std::ptr::from_ref(tokens).addr(), None);
        (key % 3) as u8
    }

    pub(super) unsafe fn build_row(key: u64, reserves: &Opaque<15>, meta: &Metadata) -> Payload {
        record(key, 'b', std::ptr::from_ref(reserves).addr(), Some(std::ptr::from_ref(meta).addr()));
        let tag = match key % 3 {
            0 => Tag::Zero,
            1 => Tag::One,
            _ => Tag::Absent,
        };
        Payload { tag, rest: [MaybeUninit::uninit(); 11] }
    }

    fn run(rows: &L1Map<u64, Reserve>, stop: Option<(u64, char)>) -> Vec<(u64, Tag)> {
        let meta = Metadata { prefix: [MaybeUninit::uninit(); 9], tokens: [MaybeUninit::uninit(); 57] };
        let state = State { prefix: [MaybeUninit::uninit(); 206], reserves: [MaybeUninit::uninit(); 15] };
        TRACE.with_borrow_mut(|trace| *trace = Trace {
            meta: std::ptr::from_ref(&meta).addr(),
            state: std::ptr::from_ref(&state).addr(),
            stop,
            ..Trace::default()
        });
        assert_eq!(ids(rows.iter()), rows.into_iter().map(|(k, _)| *k).collect::<Vec<_>>());
        let result = catch_unwind(|| project(rows.iter(), &meta, &state));
        let mut expected = Vec::new();
        'outer: for (&key, _) in rows {
            for kind in ['c', 'b'] {
                expected.push((key, kind));
                if Some((key, kind)) == stop { break 'outer; }
            }
        }
        TRACE.with_borrow(|trace| assert_eq!(trace.calls, expected));
        match stop {
            None => result.unwrap().into_iter().map(|(k, p)| (k, p.tag)).collect(),
            Some(_) => { assert!(result.is_err()); vec![] }
        }
    }

    fn item(key: u64) -> (u64, Reserve) {
        (key, [MaybeUninit::uninit(); 22])
    }

    #[test]
    fn projection_layout() {
        assert_eq!(size_of::<Iter<'_, u64, Reserve>>(), 72);
        assert_eq!(size_of::<(u64, Reserve)>(), 184);
        assert_eq!(size_of::<(u64, Payload)>(), 104);
        assert_eq!(size_of::<Option<(u64, Payload)>>(), 104);
        assert_eq!(std::mem::offset_of!(Metadata, tokens), 0x48);
        assert_eq!(std::mem::offset_of!(State, reserves), 0x670);
    }

    #[test]
    fn projection_empty_and_absent() {
        assert!(run(&L1Map::Small(VecDeque::new()), None).is_empty());
        assert!(run(&L1Map::Large(Default::default()), None).is_empty());
        let rows = L1Map::Small([item(2), item(3), item(4)].into());
        assert_eq!(run(&rows, None), vec![(2, Tag::Absent), (3, Tag::Zero), (4, Tag::One)]);
    }

    #[test]
    fn projection_wrapped_and_tree() {
        let mut queue = VecDeque::with_capacity(8);
        queue.extend((0..8).map(item));
        queue.drain(0..5);
        queue.extend((8..11).map(item));
        assert!(!queue.as_slices().1.is_empty());
        let keys = |rows: &_| run(rows, None).into_iter().map(|row| row.0).collect::<Vec<_>>();
        assert_eq!(keys(&L1Map::Small(queue)), (5..11).collect::<Vec<_>>());
        let mut input: Vec<_> = (0..129).rev().map(item).collect();
        input.push(item(u64::MAX));
        let tree = L1Map::Large(input.into_iter().collect());
        assert_eq!(keys(&tree), (0..129).chain([u64::MAX]).collect::<Vec<_>>());
    }

    #[test]
    fn projection_panic_boundaries() {
        let rows = L1Map::Large((0..65).map(item).collect());
        for key in [0, 1, 64] {
            for kind in ['c', 'b'] {
                run(&rows, Some((key, kind)));
            }
        }
        assert_eq!(run(&rows, None).len(), 65);
    }
}


// Standalone keys-only consumer of the same iterator. This also keeps the
// collector's FDE away from the final alignment pad of the object section.
#[inline(never)]
fn ids(rows: Iter<'_, u64, Reserve>) -> Vec<u64> {
    rows.map(|(k, _)| *k).collect()
}
