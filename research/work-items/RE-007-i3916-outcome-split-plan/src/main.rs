#![allow(dead_code)]
use indexmap::IndexMap;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Default)]
pub struct Leg { pub side: Side, pub units: u64 }
#[derive(Clone, Copy, Default)]
pub struct Side { pub outcome: u64, pub token: u64 }
#[repr(u64)]
pub enum Kind { A([u64; 20]) = 0, B([u64; 20]) = 1, C = 2 }
pub struct Input { pub side: Side, pub units: u64, pub cell: std::cell::UnsafeCell<()> }
pub struct Plan { pub kind: Kind, pub single: Vec<Leg>, pub per_item: Vec<Leg>, pub mode: u8 }
#[derive(Default)]
#[repr(C)]
pub struct Outcome { pub a: [u64; 3], pub tok0: u64, pub b: [u64; 3], pub tok1: u64, pub c: [u64; 10] }
#[repr(C)]
pub struct State { pub pad: [u64; 18], pub outcomes: IndexMap<u64, Outcome> }

impl State {
    #[inline(never)]
    pub fn split_plan(&self, leg: &Input) -> Result<Option<Plan>, u8> {
        let (side, total) = (leg.side, leg.units);
        let id = side.outcome;
        let outcome = self.outcomes.get(&id).map(|o| (o.tok0, o.tok1)).ok_or(4)?;
        let units = total / 1000;
        if units == 0 { return Ok(None); }
        let (t0, t1) = outcome;
        let single = vec![Leg { side, units: total }];
        Ok(Some(Plan {
            kind: Kind::C,
            single,
            per_item: vec![Leg { side: Side { outcome: id, token: t0 }, units }, Leg { side: Side { outcome: id, token: t1 }, units }],
            mode: 0,
        }))
    }
}

fn exercise<K: Copy + Eq + std::hash::Hash, V: Default>(m: &mut IndexMap<K, V>, k: &K) {
    black_box(m.get(black_box(k)));
    black_box(m.get_mut(black_box(k)));
    black_box(m.get_index_of(black_box(k)));
    black_box(m.get_full(k));
    black_box(m.insert(*k, V::default()));
    black_box(m.entry(*k).or_default());
    black_box(m.contains_key(k));
    black_box(m.swap_remove(k));
    black_box(m.shift_remove(k));
}

fn main() {
    macro_rules! users {
        ($($payload:ty),*) => { $(exercise(black_box(&mut IndexMap::<u64, $payload>::new()), black_box(&42u64));)* };
    }
    users!(Outcome, u64, [u64; 1], [u64; 2], [u64; 4], (String, [u64; 1]), (Vec<u64>, [u64; 1]), (bool, [u64; 3]), [u64; 13]);
    let s = State { pad: [0; 18], outcomes: IndexMap::new() };
    let f: fn(&State, &Input) -> Result<Option<Plan>, u8> = State::split_plan;
    black_box(black_box(f)(&s, &black_box(Input { side: Side::default(), units: 5, cell: Default::default() })).is_ok());
}
