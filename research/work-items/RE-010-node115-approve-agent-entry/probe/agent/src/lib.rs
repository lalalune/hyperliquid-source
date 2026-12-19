//! RE-010 #3924 (MIT). Model of the approve-agent entry handler in three #115 router copies
//! (0x2cf0c40 direct, 0x532f3a0 and 0x532ef40 timed/recording). Names and value types are a
//! model; only layout, control flow and calls are evidenced by the node bytes.
use chrono::NaiveDateTime;
use std::hint::black_box;
use std::marker::PhantomData;

#[repr(u16)]
pub enum ActionError {
    A0 = 0,
    Json(Box<usize>) = 0xc2,
    TooLong = 0x158,
    Invalid(&'static str) = 0x191,
    Other([u128; 6]) = 417,
}
#[repr(u8)]
pub enum Success {
    A0([u128; 7]) = 0,
    A1 = 1, A2 = 2, A3 = 3, A4 = 4, A5 = 5, A6 = 6, A7 = 7, A8 = 8, A9 = 9, A10 = 10, A11 = 11, A12 = 12, A13 = 13,
    Unit = 14,
}
pub type Reply = Result<Success, ActionError>;
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 20]);

pub trait Copy3 { const K: u8; }
pub struct A;
pub struct B;
pub struct C;
impl Copy3 for A { const K: u8 = 1; }
impl Copy3 for B { const K: u8 = 2; }
impl Copy3 for C { const K: u8 = 3; }

#[repr(C)]
pub struct State<S> {
    p0: [u8; 0x60],
    pub now: NaiveDateTime,
    p1: [u8; 0x100],
    k: PhantomData<S>,
}
#[repr(C)]
pub struct ApproveAgent {
    pub name: Option<String>,
    p0: [u64; 5],
    pub agent: Address,
}
const _: () = {
    use std::mem::offset_of as at;
    assert!(at!(ApproveAgent, agent) == 0x40 && at!(State<A>, now) == 0x60);
};

/// One week in seconds (f64 0x4592f0 = 604800.0).
const WEEK: f64 = 604800.0;

unsafe extern "Rust" {
    /// GOT 0x64e7fa0 -> 0x44b7020.
    fn parse_agent_name(name: &str, now: &NaiveDateTime) -> Result<(Option<String>, NaiveDateTime), ActionError>;
}

#[inline(never)]
fn approve<S: Copy3>(s: &mut State<S>, user: &User, agent: &Address, name: Option<String>, until: NaiveDateTime) -> Result<(), ActionError> {
    black_box((s, user, agent, name, until, S::K));
    black_box(Ok(()))
}

#[inline(always)]
fn perform<S: Copy3>(a: &ApproveAgent, user: &User, s: &mut State<S>) -> Reply {
    let agent = a.agent;
    // One Result local: Ok is written first and the length error overwrites only its tag, so the
    // 0x158 error keeps the name reference as stale payload, as in the node. Testing emptiness in
    // the else arm places the non-error path first (node `cmp $0x64; jbe`).
    let mut r: Result<Option<&String>, ActionError> = Ok(a.name.as_ref());
    if let Some(n) = &a.name {
        if n.len() > 100 {
            r = Err(ActionError::TooLong);
        } else if n.is_empty() {
            r = Ok(None);
        }
    }
    let name = r?;
    let (name, until) = match name {
        Some(n) => {
            let n = n.as_str();
            let now = s.now;
            unsafe { parse_agent_name(n, &now) }?
        }
        None => (None, support::add_seconds(&support::add_seconds(&s.now, WEEK), WEEK)),
    };
    approve(s, user, &agent, name, until)?;
    Ok(Success::Unit)
}

#[unsafe(no_mangle)]
#[inline(never)]
pub fn approve_agent_c(a: &ApproveAgent, user: &User, s: &mut State<C>) -> Reply { perform(a, user, s) }
#[unsafe(no_mangle)]
#[inline(never)]
pub fn approve_agent_a(a: &ApproveAgent, user: &User, s: &mut State<A>) -> Reply { perform(a, user, s) }
#[unsafe(no_mangle)]
#[inline(never)]
pub fn approve_agent_b(a: &ApproveAgent, user: &User, s: &mut State<B>) -> Reply { perform(a, user, s) }
