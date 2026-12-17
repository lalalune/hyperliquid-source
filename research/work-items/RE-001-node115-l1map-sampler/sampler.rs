// MIT. Node #115 latency sample entry witness.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
use base::{Entry, VacantEntry};
use observer::Observer;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Sample {
    HandleStateInput(Input),
    HandleAllStateInputs,
    BlockGap,
    WallClockBlockGap,
    TxCommit,
    ExpensiveStatus,
}

pub fn sampler<'a>(
    e: Entry<'a, Sample, Observer>,
    name: String,
    fine: bool,
    rare: bool,
) -> &'a mut Observer {
    apply(e, || {
        let mut s = Observer::new(1, &name, 1.0);
        if fine {
            s.fine = Some(0.25);
        }
        if rare {
            s.scaled = true;
        }
        s
    })
}
fn apply<'a, F: FnOnce() -> Observer>(e: Entry<'a, Sample, Observer>, f: F) -> &'a mut Observer {
    black_box(
        Entry::<'a, Sample, Observer>::or_insert_with::<F>
            as fn(Entry<'a, Sample, Observer>, F) -> &'a mut Observer,
    )(e, f)
}
pub fn insert(e: Entry<'_, Sample, Observer>, s: Observer) {
    black_box(e.or_insert(s));
}
pub fn vacant(e: VacantEntry<'_, Sample, Observer>, s: Observer) {
    black_box(e.insert(s));
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg(not(flat))]
pub enum Input {
    Inner(Inner),
    K10,
    K11,
    K12,
    K13,
    K14,
    K15,
    K16,
    K17,
}
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Inner {
    K0,
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
    K8,
    K9,
}

// Negative control with the same key width and count but no inner group.
#[cfg(flat)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Input {
    K0,
    K1,
    K2,
    K3,
    K4,
    K5,
    K6,
    K7,
    K8,
    K9,
    K10,
    K11,
    K12,
    K13,
    K14,
    K15,
    K16,
    K17,
}

#[cfg(lookup)]
mod jem;
#[cfg(lookup)]
#[unsafe(no_mangle)]
pub fn lookup(m: &mut base::L1Map<Sample, Observer>, k: Sample) -> Entry<'_, Sample, Observer> {
    m.entry(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base::{L1Map, OccupiedEntry};
    use std::collections::VecDeque;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(size_of::<Sample>(), 1);
        assert_eq!(size_of::<Entry<'_, Sample, Observer>>(), 40);
        assert_eq!(size_of::<Observer>(), 608);
        assert_eq!(size_of::<(Sample, Observer)>(), 616);
        assert_eq!(offset_of!(Observer, name), 0x28);
        assert_eq!(offset_of!(Observer, factor), 0x218);
        assert_eq!(offset_of!(Observer, scaled), 0x25c);
        assert_eq!(offset_of!(Observer, mode), 0x25d);
    }
    #[test]
    fn flags_and_reuse() {
        for (fine, rare) in [(false, false), (true, false), (true, true), (false, true)] {
            let mut map = L1Map::new();
            let k = Sample::HandleAllStateInputs;
            sampler(map.entry(k), "first".into(), fine, rare);
            assert!(map.is_large());
            let s = sampler(map.entry(k), "ignored".into(), !fine, !rare);
            assert_eq!(s.name, "first");
            assert_eq!(s.fine, fine.then_some(0.25));
            assert_eq!(s.scaled, rare);
            assert_eq!((s.factor, s.mode), (1.0, 1));
        }
    }
    #[test]
    fn boundaries() {
        use Sample::HandleStateInput as state;
        let keys = [
            state(Input::Inner(Inner::K0)),
            state(Input::Inner(Inner::K9)),
            state(Input::K10),
            state(Input::K17),
            Sample::HandleAllStateInputs,
            Sample::ExpensiveStatus,
        ];
        let mut map = L1Map::new();
        for (i, k) in keys.into_iter().enumerate().rev() {
            sampler(map.entry(k), i.to_string(), false, false);
        }
        assert!(map.iter().map(|(k, _)| *k).eq(keys));
        let mut ring = VecDeque::new();
        let e = Entry::Vacant(VacantEntry::Small {
            map: &mut ring,
            idx: 0,
            key: keys[0],
        });
        assert!(sampler(e, "ring".into(), true, true).scaled);
        let e = Entry::Occupied(OccupiedEntry::Small {
            map: &mut ring,
            idx: 0,
        });
        assert_eq!(sampler(e, "ignored".into(), false, false).fine, Some(0.25));
    }
    #[test]
    #[should_panic(expected = "Out of bounds access")]
    fn end_is_excluded() {
        let mut ring = VecDeque::new();
        let e = Entry::Occupied(OccupiedEntry::Small {
            map: &mut ring,
            idx: 0,
        });
        sampler(e, String::new(), false, false);
    }
}
