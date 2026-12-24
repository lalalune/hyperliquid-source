//! The event log entry and the log function. The node's log function only drops what it gets.
#![allow(dead_code)]

pub type User = [u8; 20];
pub type Hash = [u8; 32];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time([u32; 3]);
pub struct Log(u8);

#[repr(C)]
pub struct Named(String, u64);
#[repr(C)]
pub struct Late([u64; 2], String, String);
#[repr(C)]
pub struct Wide(String, String, String, String, [u64; 10]);

/// 176 bytes. Only `Added` is built here. The drop code shows which strings the other tags hold, but not
/// their plain fields, so `u64` stands for "nothing to drop".
pub enum Event {
    Added { usd: f64, other: u64, price: f64 },
    Deposit { usdc: f64 },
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
    V13(u64),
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
    V24(String),
}
const _: () = assert!(size_of::<Event>() == 176);

pub fn record(_log: &Log, _users: Vec<User>, _now: Time, _hash: Hash, _event: Event) {}
