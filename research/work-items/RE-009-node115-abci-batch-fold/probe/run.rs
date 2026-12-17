//! The batch runner of `apply_block`, with the fold over the batches (#115 0x2706500).
//! `ext_*` functions and the out-of-line stand-ins have no reconstructed body.
//! The closure over the actions (#115 0x2705280) is close to #115 but does not match yet (see the README).
use rayon::prelude::*;
use std::collections::BTreeSet;
use std::hint::black_box;
use std::time::Instant;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use base::Status;
/// Words between the clock and the gate flag. The second exchange layout is 0xb70 bytes longer.
const FIRST: usize = 0x170;
const SECOND: usize = 0x2de;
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

use up::*;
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
    fn ext_row(p: *const u8, e: &Signed, u: User) -> Result<Reply<Status>, Status>;
    fn ext_string(p: &Status, flag: bool) -> String;
}
/// Reads `user` and has no effect. It leaves no code, but #115 has one copy of the address more than without a later
/// borrow. What borrows it there is not known.
#[inline]
fn borrow(user: &User) {
    let mut sum = 0u64;
    for (i, b) in user.iter().enumerate() { sum = sum.wrapping_add((*b as u64) << (i & 7)); if sum == 3 { sum ^= 9 } }
    let _ = sum;
}
#[inline(never)]
fn admit<const A: usize, const B: usize, const C: usize>(x: &mut Exchange<A, B, C>, signer: User, user: User, nonce: u64) -> Result<(), Status> {
    unsafe { ext(user.as_ptr().wrapping_add(nonce as usize)); ext(signer.as_ptr()); ext_status(black_box((x as *const _ as *const u8).wrapping_add(signer[0] as usize))) }
}
#[inline(never)]
fn execute<const A: usize, const B: usize, const C: usize>(x: &mut Engine<A, B, C>, action: &Action, check: Check, user: User) -> Result<Reply<Status>, Status> {
    let signed = check?;
    unsafe { ext(x as *const _ as *const u8); ext_row(action as *const _ as *const u8, &signed, user) }
}
#[inline(never)]
fn observe(hook: &u64, kind: bool, start: &Instant) { unsafe { ext((hook as *const u64).wrapping_add(kind as usize) as *const u8); ext(start as *const _ as *const u8) } }
#[inline(never)]
fn text(e: &Status, flag: bool) -> String { unsafe { ext_string(e, flag) } }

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
            let user = batch.user;
            let nonce = batch.nonce;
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
            borrow(&user);
            let done: Vec<(Outcome, usize)> = by_priority(rows).into_iter().map(|row| {
                let Checked { action, status: Indexed { index, check } } = row;
                let signer = match &check { Ok(s) => Some(s.signer), Err(_) => None };
                let (reply, user) = if ok {
                    let reply = execute(self, action, check, batch.user);
                    let flag = action.flag;
                    let reply = match reply { Ok(reply) => Ok(unsafe { ext_tag(reply, flag) }), Err(e) => Err(text(&e, flag)) };
                    (reply, signer)
                } else {
                    refused.insert(batch.user);
                    let status = Status::Rejected;
                    (Err(base::text(&status, false)), None)
                };
                let count = self.exchange.count.get_or_insert(0);
                *count = count.saturating_add(1);
                (Outcome { reply, user }, index)
            }).collect();
            restore(done)
        }).collect()
    }
}
const _: () = assert!(size_of::<(Outcome, usize)>() == 0x48);
type Run<'b, const A: usize> = for<'a, 'c> fn(&'a mut Engine<'b, A, 0x3d, 0x614>, Vec<Group<'c>>) -> Vec<Vec<Outcome>>;
#[unsafe(no_mangle)]
pub fn entry<'b>() {
    black_box(up::keep as fn());
    black_box(observe as fn(&u64, bool, &Instant));
    black_box(Engine::run as Run<'b, FIRST>);
    black_box(Engine::run as Run<'b, SECOND>);
}
