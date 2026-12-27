#![forbid(unsafe_code)]
#![allow(dead_code)]

pub mod l1_map;
pub use l1_map::{Inner, L1Map};

use std::collections::BTreeMap;
use std::hint::black_box;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct User(pub [u8; 20]);

pub type Hash = [u8; 32];

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time(pub [u32; 3]);

#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Op {
    Supply = 0,
    Borrow = 1,
    Repay = 2,
    Withdraw = 3,
}

#[derive(Clone, Copy)]
pub enum Leg {
    Supply = 0,
    Borrow = 1,
}

impl Op {
    pub fn leg(self) -> Leg {
        match self {
            Op::Supply | Op::Repay => Leg::Supply,
            Op::Borrow | Op::Withdraw => Leg::Borrow,
        }
    }
}

#[derive(Clone)]
pub struct Balance(pub [[u64; 2]; 2]);

#[derive(Clone)]
pub struct UserState {
    pub tail: [u64; 3],
    pub balances: L1Map<u64, Balance>,
}

impl UserState {
    pub fn balance(&self, token: u64) -> Option<&Balance> {
        self.balances.get(&token)
    }

    pub fn basis_leg_match(&self, token: u64, leg: Leg) -> u64 {
        self.balances.get(&token).map_or(0, |b| match leg {
            Leg::Supply => b.0[0][0],
            Leg::Borrow => b.0[1][0],
        })
    }
}

#[repr(C)]
pub struct BolePool {
    pub users: Users,
    pub p4: [u8; 0x6c8 - 0x688],
    pub reserves: Reserves,
    pub p5: [u8; 0x6f8 - 0x6e8],
    pub users_map: L1Map<User, UserState>,
}

impl BolePool {
    pub fn apply_update(&mut self, update: Update) -> Option<UserState> {
        let Update {
            token,
            user,
            state,
            reserve,
        } = update;
        let _ = self.reserves.0.insert(token, reserve);
        self.users_map.insert(user, state)
    }
}

#[repr(C)]
pub struct Update {
    pub reserve: Reserve,
    pub state: UserState,
    pub token: u64,
    pub user: User,
}

const POW10: [f64; 256] = {
    let mut t = [0.0f64; 256];
    let mut v = 1.0f64;
    let mut i = 0;
    while i < 256 {
        t[i] = v;
        v *= 10.0;
        i += 1;
    }
    t
};

impl SpotMeta {
    pub fn wei_to_float(&self, token: u64, wei: u64) -> f64 {
        let decimals = self.tokens.get(token as usize).unwrap().wei_decimals;
        wei as f64 / POW10[decimals as usize]
    }
}

pub struct Reserves(pub L1Map<u64, Reserve>);

impl Reserves {
    pub fn get(&self, token: u64) -> Option<&Reserve> {
        self.0.get(&token)
    }
}

pub static NOBODY: UserState = UserState {
    tail: [0; 3],
    balances: L1Map::new(),
};

pub struct Users(pub Vec<UserState>);

impl Users {
    /// Stand-in for GOT callee 0x369a210.
    #[inline(never)]
    pub fn get(&self, user: User) -> &UserState {
        black_box(&user);
        self.0.get(user.0[0] as usize).unwrap_or(&NOBODY)
    }
}

/// 0xb0 = 176 bytes; starts with Option<u64> niche.
pub struct Reserve(pub Option<u64>, pub [u64; 20]);

impl Reserve {
    /// Stand-in for GOT callee 0x36a0d80.
    #[inline(never)]
    pub fn yearly_borrow_rate_f64(&self) -> f64 {
        if black_box(false) {
            panic!();
        }
        black_box(self.0.unwrap_or(0) as f64)
    }
}

#[repr(C)]
pub struct TokenInfo {
    pub p0: [u8; 0x49],
    pub wei_decimals: u8,
    pub p1: [u8; 0x158 - 0x4a],
}

const _: () = assert!(size_of::<TokenInfo>() == 0x158);

#[repr(C)]
pub struct SpotClearinghouse {
    pub p0: [u8; 0x10],
    pub meta: SpotMeta,
}

#[repr(C)]
pub struct SpotMeta {
    pub p0: [u64; 3],
    pub tokens: Vec<TokenInfo>,
}

impl SpotClearinghouse {
    /// Stand-in for GOT callee 0x3bf4b00.
    #[inline(never)]
    pub fn try_add_hold(&mut self, user: User, token: u64, amount: u64) -> bool {
        if black_box(false) {
            panic!();
        }
        black_box(&user);
        black_box((self as *mut _, token, amount));
        black_box(true)
    }
}

impl SpotMeta {
    /// Stand-in for GOT callee 0x3c49360.
    #[inline(never)]
    pub fn usdc_wei_per_base_sz(&self, token: u64) -> u64 {
        if black_box(false) {
            panic!();
        }
        black_box((self as *const _, token));
        black_box(1)
    }
}

/// Stand-in for GOT callee 0x421b2e0; arg order (token, &SpotMeta) -> String.
#[inline(never)]
pub fn token_display_name(token: u64, meta: &SpotMeta) -> String {
    if black_box(false) {
        panic!();
    }
    black_box((token, meta as *const _));
    black_box(String::new())
}

pub mod tree_keep {
    use super::*;

    #[inline(never)]
    pub fn keep_search_trees(
        m1: &mut BTreeMap<u64, Balance>,
        m2: &mut BTreeMap<u64, Reserve>,
        k: u64,
    ) -> (Option<u64>, Option<u64>) {
        let a = m1.get(&k).map(|b| b.0[0][0]);
        let b = m1.get_mut(&k).map(|b| b.0[1][0]);
        let c = m2.get(&k).and_then(|r| r.0);
        let d = m2.get_mut(&k).and_then(|r| r.0);
        (a.or(b), c.or(d))
    }
}

#[repr(C)]
pub struct Named(pub String, pub u64);

#[repr(C)]
pub struct Late(pub [u64; 2], pub String, pub String);

#[repr(C)]
pub struct Wide(
    pub String,
    pub String,
    pub String,
    pub String,
    pub [u64; 10],
);

pub enum Event {
    Added {
        usd: f64,
        other: u64,
        price: f64,
    },
    V1(u64),
    V2(u64),
    V3(u64),
    V4(u64),
    V5(u64),
    V6(u64),
    V7(u64),
    V8(String, String),
    V9(String, String),
    V10(String, Vec<Named>),
    V11(String),
    V12(u64),
    V13 {
        usd: f64,
        to: bool,
    },
    V14(u64),
    V15(Late),
    V16(String),
    V17(String),
    V18(String),
    V19(String),
    V20(String),
    V21(Wide),
    V22(String),
    V23(String, String),
    V24 {
        token: String,
        op: Op,
        amount: f64,
        interest: f64,
    },
}

const _: () = assert!(size_of::<Event>() == 176);

pub trait AuxLog {
    fn record_ledger_event(&mut self, users: Vec<User>, now: Time, hash: Hash, event: Event);
}

pub struct AuxNoop(pub u8);

impl AuxLog for AuxNoop {
    /// Stand-in for GOT callee 0x3fbb2a0.
    #[inline(never)]
    fn record_ledger_event(&mut self, users: Vec<User>, now: Time, hash: Hash, event: Event) {
        black_box((self as *mut _, users, now, hash, event));
    }
}

#[repr(C)]
pub struct AuxRecording {
    pub words: [u64; 0xb70 / 8],
}

impl AuxLog for AuxRecording {
    /// Stand-in for GOT callee 0x51fb310.
    #[inline(never)]
    fn record_ledger_event(&mut self, users: Vec<User>, now: Time, hash: Hash, event: Event) {
        black_box((self as *mut _, users, now, hash, event));
    }
}
