use std::mem::MaybeUninit;

/// A 20-byte user key, as stored in a stream row.
#[derive(Clone, Copy)]
pub struct User(pub [u8; 20]);

/// Key of the map at exchange +0x968. Equality is compiled inline in 0x26fe6d0.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UsageKey(pub [u8; 20]);
impl std::hash::Hash for UsageKey {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
pub type UsageMap = IndexMap<UsageKey, Usage, RandomState>;

/// The 12 clock bytes at exchange +0x60: packed date, seconds, nanoseconds.
#[derive(Clone, Copy)]
pub struct Clock {
    date: i32,
    seconds: u32,
    nanos: u32,
}
impl Default for Clock {
    // The vacant entry at 0x26f6c09 stores this date and two zero words.
    fn default() -> Self {
        Clock { date: 0xf6401a, seconds: 0, nanos: 0 }
    }
}
impl Clock {
    /// Days from the common era of a date packed as year, ordinal and flags.
    fn days(&self) -> i32 {
        let mut year = (self.date >> 13) - 1;
        let mut days = 0;
        if year < 0 {
            let excess = 1 + (-year) / 400;
            year += excess * 400;
            days -= excess * 146_097;
        }
        let century = year / 100;
        days += ((year * 1461) >> 2) - century + (century >> 2);
        days + ((self.date as u32 >> 4) & 0x1ff) as i32
    }
    #[inline]
    fn subsec_millis(&self) -> u32 {
        self.nanos / 1_000_000
    }
    #[inline]
    fn timestamp(&self) -> i64 {
        (self.days() as i64 - 719_163) * 86_400 + self.seconds as i64
    }
    /// Binding the product first gives the addition its native operand order.
    #[inline]
    fn timestamp_millis(&self) -> i64 {
        let as_ms = self.timestamp() * 1000;
        as_ms + self.subsec_millis() as i64
    }
    fn millis(&self) -> u64 {
        self.timestamp_millis().max(0) as u64
    }
}

/// A 64-byte map value. Only weight and charged are used by the caller.
#[repr(C)]
pub struct Usage {
    first: u64,
    weight: u64,
    middle: [u64; 4],
    charged: Clock,
    flags: [u8; 3],
}
impl Default for Usage {
    fn default() -> Self {
        Usage { first: 0, weight: 0, middle: [0; 4], charged: Clock::default(), flags: [0, 2, 0] }
    }
}

#[repr(C)]
pub struct Exchange {
    pub sequence: Option<u64>,
    pub _a: [u8; 0x50 - 0x10],
    pub dispatches: u64,
    pub _b: [u8; 8],
    pub clock: Clock,
    pub _c: [u8; 0x78 - 0x6c],
    pub active: bool,
    pub _d: [u8; 0x968 - 0x79],
    pub usage: UsageMap,
}

/// Payloads are opaque. Their destructor stays external, so the cleanup
/// path can itself unwind.
pub struct Owned(u64);
impl Drop for Owned {
    fn drop(&mut self) {
        release(self)
    }
}

/// Only tag 0xd0 is observed here. The owning variants keep the drop glue
/// large enough to stay out of line, as 0x2df6730 is.
#[repr(u16)]
pub enum ActionError {
    Payload(Owned) = 0,
    Pair(Owned, Owned) = 1,
    Text(String) = 2,
    List(Vec<Owned>) = 3,
    Triple(Owned, Owned, String) = 4,
    Expired = 0xd0,
    Opaque([MaybeUninit<u128>; 6]) = 417,
}
/// Fifteen success tags, so a failed reply takes tag 15.
#[repr(u8)]
pub enum Success {
    A0([MaybeUninit<u128>; 7]) = 0,
    A1(u64) = 1,
    A2 = 2,
    A3 = 3,
    A4 = 4,
    A5 = 5,
    A6 = 6,
    A7 = 7,
    A8 = 8,
    A9 = 9,
    A10 = 10,
    A11 = 11,
    A12 = 12,
    A13 = 13,
    A14 = 14,
}
pub type Reply = Result<Success, ActionError>;

/// 240 opaque bytes with out-of-line drop glue (0x277eab0).
#[repr(C)]
pub struct Action {
    kind: ActionKind,
    owned: ActionPayload,
    rest: [u64; 25],
}
pub enum ActionPayload {
    Text(String),
    Pair(Owned, Owned),
    List(Vec<Owned>),
    Strings(Vec<String>),
}
#[repr(u64)]
#[derive(Clone, Copy)]
pub enum ActionKind {
    First = 0,
    Last = 91,
}

#[derive(Clone, Copy)]
pub struct Meta(u64, u64);

/// The 0x148-byte input row.
pub struct Row {
    deadline: Option<u64>,
    action: Action,
    meta: Meta,
    user: User,
    flag: bool,
    context: Option<[u8; 32]>,
}

/// The 0x28-byte converted reply.
#[repr(u8)]
pub enum Converted {
    A0([u64; 4]) = 0,
    A1(Owned) = 1,
    Unit = 14,
    Failed(String) = 15,
}
#[repr(C)]
pub struct Handled {
    action: Action,
    reply: Converted,
    user: User,
}
/// The 0x168-byte output slot.
pub struct Receipt {
    handled: Handled,
    meta: Meta,
    context: Option<[u8; 32]>,
}
