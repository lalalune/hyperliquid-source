//! The batch runner of `apply_block`: check every batch in parallel, then run the batches in order.
//! Only `Engine::run` and the rayon, core and alloc code it instantiates are compared with #115.
//! The per-batch closures show the intended logic. They do not match yet (see the README).
//! `ext_*` functions and the out-of-line stand-ins have no reconstructed body.
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[allow(dead_code)]
#[repr(u16, align(16))]
pub enum Status {
    Message { a: [u8; 20], b: [u8; 20], c: [u8; 32], detail: Vec<u8> } = 0,
    Rejected = 0xc6,
    Nested { detail: Vec<Status> } = 0x1a1,
}
/// Words between the clock and the gate flag. The second exchange layout is 0xb70 bytes longer.
const FIRST: usize = 0x170;
const SECOND: usize = 0x2de;
pub type User = [u8; 20];
#[repr(C)]
pub struct Action { head: [u64; 2], kind: Kind, x: [u8; 5], flag: bool, y: [u8; 2] }
#[repr(C)]
pub struct Kind { tag: u32, rest: [u32; 0x53] }
const _: () = assert!(size_of::<Action>() == 0x168 && std::mem::offset_of!(Action, flag) == 0x165);
#[repr(C)]
pub struct Batch { actions: Vec<Action>, nonce: u64, user: User }
/// Accounts a checked action resolves to. The byte is 0 where #115 builds it.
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

#[allow(dead_code)]
pub enum Detail { A([u8; 40]), B, C, D, E(String) }
#[allow(dead_code)]
pub enum Reply<E> {
    A(Vec<Detail>), B(Vec<Option<String>>), C([u8; 32]), D(Vec<u64>), E(Option<String>), F(Option<String>),
    G, H, I, J, K, L, M(Vec<String>), N, O, Err(E),
}
pub struct Outcome { reply: Reply<String>, user: Option<User> }

#[repr(C)]
pub struct Exchange<const A: usize, const B: usize, const C: usize> {
    count: Option<u64>,
    time: u64,
    pad: [u64; A],
    m0: [u8; 2], lax: bool, m1: [u8; 5],
    b: [u64; B],
    gate: [u64; C],
    tail: u64,
}
pub struct Engine<'a, const A: usize, const B: usize, const C: usize> { exchange: &'a mut Exchange<A, B, C> }

unsafe extern "Rust" {
    fn ext_check(a: &Action) -> Check;
    fn ext_gate(a: &u64, lax: bool, batch: &Batch, time: u64, b: &u64) -> bool;
    fn ext_tag(reply: Reply<Status>, flag: bool) -> Reply<String>;
    fn ext(p: *const u8);
    fn ext_bool(p: &Kind) -> bool;
    fn ext_alo(p: &Kind) -> bool;
    fn ext_status(p: *const u8) -> Result<(), Status>;
    fn ext_row(p: *const u8, e: Check, u: User) -> Reply<Status>;
    fn ext_string(p: &Status, flag: bool) -> String;
}
#[inline(never)]
fn admit<const A: usize, const B: usize, const C: usize>(x: &mut Exchange<A, B, C>, signer: User, user: User, nonce: u64) -> Result<(), Status> {
    unsafe { ext(user.as_ptr().wrapping_add(nonce as usize)); ext(signer.as_ptr()); ext_status(black_box((x as *const _ as *const u8).wrapping_add(signer[0] as usize))) }
}
#[inline(never)]
fn execute<const A: usize, const B: usize, const C: usize>(x: &mut Engine<A, B, C>, action: &Action, check: Check, user: User) -> Reply<Status> {
    unsafe { ext(x as *const _ as *const u8); ext_row(action as *const _ as *const u8, check, user) }
}
#[inline(never)]
fn observe(hook: &u64, kind: bool, start: &Instant) { unsafe { ext((hook as *const u64).wrapping_add(kind as usize) as *const u8); ext(start as *const _ as *const u8) } }
#[inline(never)]
fn text(e: &Status, flag: bool) -> String { unsafe { ext_string(e, flag) } }
impl Reply<Status> {
    #[inline]
    fn finish(self, flag: bool) -> Reply<String> {
        match self {
            Reply::Err(e) => Reply::Err(text(&e, flag)),
            reply => unsafe { ext_tag(reply, flag) },
        }
    }
}

fn by_priority(rows: Vec<Checked>) -> Vec<Checked> {
    let (mut first, mut alo, mut cancel, mut rest) = (vec![], vec![], vec![], vec![]);
    for row in rows {
        let kind = &row.action.kind;
        if kind.tag == 0x86 { first.push(row) }
        else if unsafe { ext_bool(kind) } { cancel.push(row) }
        else if unsafe { ext_alo(kind) } { alo.push(row) }
        else { rest.push(row) }
    }
    [first, alo, cancel, rest].into_iter().flatten().collect()
}

#[inline(never)]
fn prepare<'a, const A: usize, const B: usize, const C: usize>(x: &Engine<A, B, C>, group: Group<'a>) -> Prepared<'a> {
    let (batch, rows) = group;
    unsafe { ext(x as *const _ as *const u8) };
    assert_eq!(batch.actions.len(), rows.len());
    let out = batch.actions.par_iter().zip(rows).enumerate()
        .map(|(index, (action, e))| Checked { action, status: Indexed { index, check: e.and_then(|()| unsafe { ext_check(action) }) } }).collect();
    (batch, out)
}

impl<const A: usize, const B: usize, const C: usize> Engine<'_, A, B, C> {
    #[inline(never)]
    pub fn run(&mut self, groups: Vec<Group>) -> Vec<Vec<Outcome>> {
        let start = Instant::now();
        let this = &*self;
        let prepared: Vec<Prepared> = groups.into_par_iter().map(|g| prepare(this, g)).collect();
        if A == SECOND {
            // Optional histogram at exchange +0x12a0. The first copy has no such call.
            let hook = unsafe { &*self.exchange.pad.as_ptr().add(0x251) };
            if *hook != 0x8000000000000001 { observe(hook, false, &start) }
        }
        let mut refused: BTreeSet<User> = BTreeSet::new();
        prepared.into_iter().map(|(batch, rows)| {
            let (user, nonce) = (batch.user, batch.nonce);
            let mut ok = {
                let x = &*self.exchange;
                let time = x.time;
                unsafe { ext_gate(&x.gate[0], x.lax, batch, time, &x.tail) }
            };
            if ok {
                match admit(self.exchange, user, user, nonce) {
                    Ok(()) => {}
                    Err(e) => { ok = false; drop(e) }
                }
            }
            let rows = by_priority(rows);
            let mut done: Vec<(Outcome, usize)> = rows.into_iter().map(|row| {
                let (action, index) = (row.action, row.status.index);
                let signer = row.status.check.as_ref().ok().map(|s| s.signer);
                let (reply, user) = if ok {
                    (execute(self, action, row.status.check, batch.user).finish(action.flag), signer)
                } else {
                    refused.insert(batch.user);
                    (Reply::Err(Status::Rejected).finish(false), None)
                };
                let x = &mut *self.exchange;
                x.count = Some(x.count.map_or(1, |n| n.saturating_add(1)));
                (Outcome { reply, user }, index)
            }).collect();
            done.sort_by_key(|r| r.1);
            done.into_iter().map(|r| r.0).collect()
        }).collect()
    }
}
const _: () = assert!(size_of::<(Outcome, usize)>() == 0x48);
type Run<'b, const A: usize> = for<'a, 'c> fn(&'a mut Engine<'b, A, 0x3d, 0x614>, Vec<Group<'c>>) -> Vec<Vec<Outcome>>;
#[unsafe(no_mangle)]
pub fn entry<'b>() {
    black_box(observe as fn(&u64, bool, &Instant));
    black_box(Engine::run as Run<'b, FIRST>);
    black_box(Engine::run as Run<'b, SECOND>);
}
