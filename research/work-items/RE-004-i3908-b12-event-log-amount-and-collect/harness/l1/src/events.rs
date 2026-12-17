#![forbid(unsafe_code)]
//! Ledger events sent to an optional log.

use std::hint::black_box;

use crate::parse::Meta;

pub mod clock;
pub mod record;

pub type User = [u8; 20];

/// Powers of ten by repeated multiplication (table `0x7cab68`).
static POW10: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut i = 1;
    while i < 256 {
        table[i] = table[i - 1] * 10.0;
        i += 1;
    }
    table
};

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);

/// Boundary for the GOT slot `0x64e0990` (body not modelled).
#[inline(never)]
pub fn now() -> Time {
    black_box(Time([0; 3]))
}

#[repr(C)]
pub struct Context {
    pub tag: u32,        // +0x00
    pub a: u64,          // +0x08
    pub pad10: [u64; 3], // +0x10
    pub b: u64,          // +0x28
    pub pad30: [u64; 6], // +0x30
    pub time: Time,      // +0x60
}

pub enum Event {
    First { amount: f64, user: User },
    Second { amount: f64, from: User, to: User, flag: bool },
    Third { amount: f64, user: User, flag: bool },
    Largest(String, [u64; 22]),
}

/// Field order as declared; rustc places `event` at +0x00, `hash` at +0xc8 and `time` at +0xe8.
pub struct Record {
    pub time: Time,
    pub hash: [u8; 32],
    pub event: Event,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Header(pub [u64; 3]);

pub struct Sink {
    pub name: String,
    pub words: [u64; 116],
}

#[repr(C)]
pub struct State {
    pub pad00: [u64; 243],
    pub sink: Option<Sink>, // +0x798
    pub header: Header,     // +0xb50
    pub kind: u8,           // +0xb68
}

impl Sink {
    /// Boundary for `0x51ca4e0` (body not modelled).
    #[inline(never)]
    pub(crate) fn send(&mut self, kind: u8, now: &Time, record: &Record, header: &Header) {
        black_box((&self.name, kind, now, record as *const _ as usize, header));
    }
}

impl Meta {
    pub(crate) fn units(&self, token: usize, amount: u64) -> f64 {
        amount as f64 / POW10[usize::from(self.token_infos.get(token).unwrap().wei_decimals)]
    }
}

impl State {
    fn log(&mut self, build: impl FnOnce() -> Record) {
        let State { sink, header, kind, .. } = self;
        if let Some(sink) = sink {
            let kind = *kind;
            let now = now();
            let record = build();
            sink.send(kind, &now, &record, &{ *header });
        }
    }
}

/// Target `0x51fbe10` (344 B).
#[inline(never)]
fn log_51fbe10<F: FnOnce() -> Record>(state: &mut State, build: F) {
    state.log(build);
}

/// Target `0x51fc5d0` (378 B).
#[inline(never)]
fn log_51fc5d0<F: FnOnce() -> Record>(state: &mut State, build: F) {
    state.log(build);
}

/// Target `0x51fc750` (405 B).
#[inline(never)]
fn log_51fc750<F: FnOnce() -> Record>(state: &mut State, build: F) {
    state.log(build);
}

#[inline(never)]
pub fn first(state: &mut State, context: &Context, meta: &Meta, amount: u64, token: usize, user: User, what: u8) {
    log_51fbe10(state, move || record::first(context, meta, what, amount, token, user));
}

#[inline(never)]
pub fn second(state: &mut State, context: &Context, meta: &Meta, amount: u64, token: usize, users: [User; 2], what: u8, flag: bool) {
    let [from, to] = users;
    log_51fc5d0(state, move || {
        // Fixes the closure layout: `from` at +0x20, `to` at +0x34.
        let _ = (&from, &to);
        record::second(context, what, amount, token, to, from, flag, meta)
    });
}

#[inline(never)]
pub fn third(state: &mut State, context: &Context, meta: &Meta, amount: u64, token: usize, user: User, what: u8, flag: bool) {
    log_51fc750(state, move || record::third(context, amount, token, user, what, flag, meta));
}

#[inline(never)]
pub(crate) fn hash_aux(a: u64) -> [u8; 32] {
    record::event_hash(1, a, a, a)
}

#[inline(never)]
pub fn anchor() {
    black_box(now as fn() -> Time);
    black_box(hash_aux as fn(u64) -> [u8; 32]);
    black_box(first as fn(&mut State, &Context, &Meta, u64, usize, User, u8));
    black_box(second as fn(&mut State, &Context, &Meta, u64, usize, [User; 2], u8, bool));
    black_box(third as fn(&mut State, &Context, &Meta, u64, usize, User, u8, bool));
}
