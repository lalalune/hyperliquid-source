#![forbid(unsafe_code)]
//! Event for an amount of a token credited to one user.

use std::hint::black_box;

use crate::meta::{SpotMeta, User};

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

#[repr(C)]
pub struct Context {
    pub tag: u32,        // +0x00
    pub a: u64,          // +0x08
    pub pad10: [u64; 3], // +0x10
    pub b: u64,          // +0x28
    pub pad30: [u64; 6], // +0x30
    pub time: Time,      // +0x60
}

/// Only the variant at index 18 and the enum size (0xb0 B) are observed.
pub enum Event {
    V0,
    V1,
    V2,
    V3,
    V4,
    V5,
    V6,
    V7,
    V8,
    V9,
    V10,
    V11,
    V12,
    V13,
    V14,
    V15,
    V16,
    V17,
    Credit { amount: f64, name: String },
    Largest(String, [u64; 19]),
}

#[repr(C)]
pub struct Sink(pub [u8; 64]);

impl Sink {
    /// Boundary for the GOT slot `0x64e6ad0` (body not modelled).
    #[inline(never)]
    pub fn send(&mut self, users: Vec<User>, time: &Time, hash: &[u64; 4], event: Event) {
        black_box((&mut self.0, users.as_ptr(), time, hash, &event as *const Event as usize));
        // #115 lists this call in its LSDA (it may unwind): keep it from being inferred nounwind.
        if black_box(false) {
            panic!()
        }
    }
}

/// Boundary for the GOT slot `0x64e5050` (body not modelled).
#[inline(never)]
pub fn token_name(token: usize, meta: &SpotMeta) -> String {
    black_box((token, meta.token_infos.len()));
    // #115 lists this call in its LSDA (it may unwind): keep it from being inferred nounwind.
    if black_box(false) {
        panic!()
    }
    black_box(String::new())
}

/// Boundary for `0x421dc00` (body not modelled).
#[inline(never)]
pub(crate) fn event_hash(kind: u8, b: u64, a: u64, index: u64) -> [u64; 4] {
    assert!(black_box(index) < 1 << 40);
    black_box((kind, b, a));
    black_box([0; 4])
}

impl Context {
    fn hash(&self, kind: u8) -> [u64; 4] {
        if self.tag == 1 { event_hash(kind, self.b, self.a, 0) } else { [0; 4] }
    }
}

impl SpotMeta {
    fn units(&self, token: usize, amount: u64) -> f64 {
        amount as f64 / POW10[usize::from(self.token(token).wei_decimals)]
    }
}

#[repr(C)]
pub struct StateA {
    pub context: Context,  // +0x000
    pub pad70: [u64; 4],   // +0x070
    pub meta: SpotMeta,    // +0x090
    pub padc0: [u8; 2778], // +0x0c0
    pub kind: u8,          // +0xb9a
    pub sink: Sink,        // +0xb9b
}

#[repr(C)]
pub struct StateB {
    pub context: Context,  // +0x000
    pub pad70: [u64; 4],   // +0x070
    pub meta: SpotMeta,    // +0x090
    pub padc0: [u64; 224], // +0x0c0
    pub sink: Sink,        // +0x7c0
    pub pad800: [u8; 3850],
    pub kind: u8, // +0x170a
}

/// Target `0x54f2dd0` (552 B).
#[inline(never)]
pub fn reward_54f2dd0(state: &mut StateA, user: &User, amount: u64, token: usize) -> f64 {
    if amount == 0 {
        return 0.0;
    }
    let name = token_name(token, &state.meta);
    state.sink.send(
        vec![*user],
        &{ state.context.time },
        &state.context.hash(state.kind),
        Event::Credit { name, amount: state.meta.units(token, amount) },
    );
    state.meta.units(token, amount)
}

/// Target `0x54f3000` (552 B).
#[inline(never)]
pub fn reward_54f3000(state: &mut StateB, user: &User, amount: u64, token: usize) -> f64 {
    if amount == 0 {
        return 0.0;
    }
    let name = token_name(token, &state.meta);
    state.sink.send(
        vec![*user],
        &{ state.context.time },
        &state.context.hash(state.kind),
        Event::Credit { name, amount: state.meta.units(token, amount) },
    );
    state.meta.units(token, amount)
}

#[inline(never)]
pub(crate) fn hash_aux(kind: u8, a: u64) -> [u64; 4] {
    event_hash(kind, a, a, a)
}

#[inline(never)]
pub fn anchor() {
    black_box(hash_aux as fn(u8, u64) -> [u64; 4]);
    black_box(token_name as fn(usize, &SpotMeta) -> String);
    black_box(reward_54f2dd0 as fn(&mut StateA, &User, u64, usize) -> f64);
    black_box(reward_54f3000 as fn(&mut StateB, &User, u64, usize) -> f64);
}
