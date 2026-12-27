//! Callers in another module, as the event handler is in the node.
use crate::tracker::*;
use base::*;

#[global_allocator]
static ALLOCATOR: Jemalloc = Jemalloc;

pub fn other_drop(v: Vec<Option<Decided>>, w: Option<Decided>) {
    drop(v);
    drop(w);
}
pub fn run(t: &mut Tracker, a: Vote<'_>, b: Vote<'_>) -> usize {
    show() + t.add(a).is_some() as usize + t.add(b).is_some() as usize
}
pub fn prune(t: &mut Tracker, v: Vote<'_>) -> Vec<u64> {
    t.rounds.prune(5, v.keys, (2, 5))
}
#[inline(never)]
pub fn users() {
    std::hint::black_box((run as *const (), prune as *const (), other_drop as *const ()));
}
