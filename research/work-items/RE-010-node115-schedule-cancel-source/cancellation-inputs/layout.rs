//! Standalone object probe. Observe iterator construction across two
//! opaque boundaries without linking replacement collectors.
#[path = "../../../../src/action-dispatch/src/accounts/cancellation_inputs.rs"]
mod inputs;
use inputs::{Additional, Orders, Payload, Slot};
use std::collections::{btree_map, btree_set, vec_deque};
type Base<'a> = (btree_set::Iter<'a, usize>, &'a Vec<Slot>);
enum Extra<'a> {
    Tree(btree_map::Iter<'a, u64, Payload>),
    Ring(vec_deque::Iter<'a, (u64, Payload)>),
}
struct Combined<'a> {
    extra: Extra<'a>,
    base: Base<'a>,
}
#[inline(never)]
fn observe<T>(out: &mut [u64; 3], value: T) {
    std::hint::black_box((out, &value));
}
#[no_mangle]
pub fn build(out: &mut [u64; 3], v: &Orders, slots: &Vec<Slot>, mode: u32) {
    if mode == 0 {
        observe(out, (v.indices.iter(), slots))
    } else {
        let base = (v.indices.iter(), slots);
        let extra = match &v.additional {
            Additional::Tree(t) => Extra::Tree(t.iter()),
            Additional::Deque(d) => Extra::Ring(d.iter()),
        };
        observe(out, Combined { extra, base })
    }
}
