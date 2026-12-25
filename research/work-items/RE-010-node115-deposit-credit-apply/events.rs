//! The event log entry and the log functions of the three routers. The recording router (cfg `recording`) has a
//! real log. The other two only drop what they get.
#![allow(dead_code)]

pub type User = [u8; 20];
pub type Hash = [u8; 32];
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Time([u32; 3]);
#[cfg(not(recording))]
pub struct Log(u8);
/// The recording router's log keeps rows.
#[cfg(recording)]
#[repr(C)]
pub struct Log {
    rows: std::cell::RefCell<Vec<Row>>,
    rest: [u64; 0x16a],
}
pub struct Row { users: Vec<User>, event: Event, now: Time, hash: Hash }

#[repr(C)]
pub struct Named(String, u64);
#[repr(C)]
pub struct Late([u64; 2], String, String);
#[repr(C)]
pub struct Wide(String, String, String, String, [u64; 10]);

/// 176 bytes. Only `Added` and `V13` are built here. The drop code shows which strings the other tags hold, but not
/// their plain fields, so `u64` stands for "nothing to drop".
pub enum Event {
    /// Vote handler.
    Added { usd: f64, other: u64, price: f64 },
    /// Bridge deposit credit.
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
    /// Ledger transfer.
    V13 { usd: f64, to: bool },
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

#[cfg(not(recording))]
pub fn record(_log: &Log, _users: Vec<User>, _now: Time, _hash: Hash, _event: Event) {}
/// Stand-in that takes its arguments like the node's function: a closure owns the users and the event and
/// borrows the time and the hash. It runs only while the log is on.
#[cfg(recording)]
#[inline(never)]
pub fn record(log: &Log, users: Vec<User>, now: Time, hash: Hash, event: Event) {
    std::hint::black_box((&now, &hash));
    log.with(|log| log.rows.borrow_mut().push(Row { users, event, now, hash }));
}
#[cfg(recording)]
impl Log {
    fn with(&self, f: impl FnOnce(&Log)) {
        if self.rest[0] != 0 {
            f(self);
        }
    }
}
