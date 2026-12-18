// MIT. Node #115 numeric step entry. The block scopes the formatting arguments.
#![allow(dead_code)]
#[path = "../../../src/node115-base/src/l1_map.rs"]
mod base;
#[path = "../RE-001-node115-l1map-sampler/jem.rs"]
#[cfg(not(test))]
mod jem;
use base::{Entry, VacantEntry};
use deps::Step;
use observer::Observer;
use std::hint::black_box;
#[unsafe(no_mangle)]
pub fn task<'a>(e: Entry<'a, Step, Observer>, step: Step, scale: bool) -> &'a mut Observer {
    apply(e, || {
        let prefix = "seq_task";
        const NAME: &str = "begin_block";
        let mut s = Observer::new(
            0,
            &{ std::fmt::format(format_args!("{}/{}/{}", prefix, NAME, step)) },
            0.01,
        );
        if scale {
            s.scaled = true;
        }
        s.fine = Some(0.01);
        s
    })
}
fn apply<'a, F: FnOnce() -> Observer>(e: Entry<'a, Step, Observer>, f: F) -> &'a mut Observer {
    black_box(
        Entry::<'a, Step, Observer>::or_insert_with::<F>
            as fn(Entry<'a, Step, Observer>, F) -> &'a mut Observer,
    )(e, f)
}
#[unsafe(no_mangle)]
pub fn insert(e: Entry<'_, Step, Observer>, s: Observer) {
    black_box(e.or_insert(s));
}
#[unsafe(no_mangle)]
pub fn vacant(e: VacantEntry<'_, Step, Observer>, s: Observer) {
    black_box(e.insert(s));
}

#[test]
fn numeric_step_miss_then_hit() {
    assert_eq!(std::mem::size_of::<(Step, Observer)>(), 616);
    assert_eq!(std::mem::offset_of!(Observer, scaled), 0x25c);
    for (n, scale) in [(0, false), (u64::MAX, true)] {
        let mut m = base::L1Map::new();
        let s = task(m.entry(Step(n)), Step(n), scale);
        assert_eq!(s.name, format!("seq_task/begin_block/{n}"));
        assert_eq!(
            (s.mode, s.factor, s.fine, s.scaled),
            (0, 0.01, Some(0.01), scale)
        );
        s.fine = None;
        let again = task(m.entry(Step(n)), Step(n), !scale);
        assert_eq!((again.fine, again.scaled), (None, scale));
        assert!(m.is_large());
        assert_eq!(m.len(), 1);
    }
}
