// Independently authored from #115 static observations; MIT.
use std::collections::BTreeMap;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Condition {
    A([u64; 6]), B([u64; 6]), C([u64; 6]),
    D([u64; 6]), E([u64; 6]), F([u64; 6]),
}
// Slot positions express the observed vtable, not recovered method names.
pub trait ForkName {
    fn slot24(&self) {}
    fn slot32(&self) {}
    fn slot40(&self) {}
    fn name(&self) -> &str;
}
#[repr(C)]
pub struct ForkMap {
    pub prefix: [usize; 3],
    pub conditions: BTreeMap<&'static str, Condition>,
}
#[inline(never)]
#[unsafe(no_mangle)]
pub fn fork_lookup(map: &ForkMap, fork: Box<dyn ForkName>) -> Option<Condition> {
    map.conditions.get(fork.name()).copied()
}
#[cfg(not(test))]
extern crate fork_alloc;
#[cfg(not(test))]
#[global_allocator]
static ALLOC: fork_alloc::Boundary = fork_alloc::Boundary;
