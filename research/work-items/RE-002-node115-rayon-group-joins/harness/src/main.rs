//! The parallel first pass of the batch runner: every batch of checked actions is prepared on the rayon pool.
//! The types follow RE-009-node115-abci-batch-runner/probe/run.rs. Functions named `ext_*` are stand-ins that are only called.
#![allow(dead_code)]
use rayon::prelude::*;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
mod glue;

#[repr(u16, align(16))]
pub enum Status {
    Message { a: [u8; 20], b: [u8; 20], c: [u8; 32], detail: Vec<u8> } = 0,
    Rejected = 0xc6,
    Nested { detail: Vec<Status> } = 0x1a1,
}
pub type User = [u8; 20];
#[repr(C)]
pub struct Action { head: [u64; 45] }
const _: () = assert!(size_of::<Action>() == 0x168);
#[repr(C)]
pub struct Batch { actions: Vec<Action>, nonce: u64, user: User }
/// Accounts a checked action resolves to.
#[repr(C)]
pub struct Signed { kind: u8, signer: User, account: User, owner: User }
pub type Check = Result<Signed, Status>;
#[repr(C)]
pub struct Indexed { index: usize, check: Check }
#[repr(C)]
pub struct Checked<'a> { action: &'a Action, status: Indexed }
const _: () = assert!(size_of::<Checked>() == 144 && size_of::<Check>() == 112 && size_of::<Prior>() == 112);
type Prior = Result<(), Status>;
type Group<'a> = (&'a Batch, Vec<Prior>);
type Prepared<'a> = (&'a Batch, Vec<Checked<'a>>);

pub struct Engine<'a> { exchange: &'a mut [u64; 4] }

#[inline(never)]
fn ext_check(a: &Action) -> Check { black_box(a); black_box(None).unwrap() }
#[inline(never)]
fn ext(p: *const u8) { black_box(p); }

#[cfg_attr(not(pi), inline(never))]
fn prepare<'a>(x: &Engine, group: Group<'a>) -> Prepared<'a> {
    let (batch, rows) = group;
    ext(x as *const _ as *const u8);
    assert_eq!(batch.actions.len(), rows.len());
    let out = batch.actions.par_iter().zip(rows).enumerate()
        .map(|(index, (action, e))| Checked { action, status: Indexed { index, check: e.and_then(|()| ext_check(action)) } }).collect();
    (batch, out)
}
impl Engine<'_> {
    #[inline(never)]
    pub fn run<'a>(&mut self, groups: Vec<Group<'a>>) -> Vec<Prepared<'a>> {
        let this = &*self;
        groups.into_par_iter().map(|g| prepare(this, g)).collect()
    }
}
fn main() {
    black_box(Engine::run as for<'a, 'c> fn(&'a mut Engine<'static>, Vec<Group<'c>>) -> Vec<Prepared<'c>>);
    #[cfg(du)] black_box(std::ptr::drop_in_place::<Status> as *const ());
    #[cfg(dv)] black_box(std::ptr::drop_in_place::<Vec<Checked>> as *const ());
    #[cfg(dw)] black_box(std::ptr::drop_in_place::<Vec<Prior>> as *const ());
    #[cfg(dg)] black_box(std::ptr::drop_in_place::<[Group]> as *const ());
    #[cfg(dp)] black_box(std::ptr::drop_in_place::<[Prepared]> as *const ());
    glue::keep();
}
