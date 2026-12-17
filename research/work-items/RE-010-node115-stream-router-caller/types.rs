use std::mem::MaybeUninit;

/// Key of the map at exchange +0x968. Its equality is compiled inline in
/// 0x26fe6d0, unlike the alias map's key.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UsageKey(pub [u8; 20]);
impl std::hash::Hash for UsageKey {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}

/// The 12 clock bytes at exchange +0x60.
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

/// A 64-byte map value. Only weight and charged are used by the callers.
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

/// 64 bytes copied from exchange +0x3858. The words are opaque. A field
/// with a niche is a layout hypothesis: without one rustc would place the
/// block after both references in Request.
#[derive(Clone, Copy)]
pub struct Settings {
    words: [u64; 7],
    flag: bool,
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
    pub usage: IndexMap<UsageKey, Usage, SipState>,
    pub _e: [u8; 0x3858 - 0x968 - 72],
    pub settings: Settings,
    pub _f: [u8; 0x3ca0 - 0x3858 - 64],
    pub alias_table: IndexMap<User, User, SipState>,
    pub _g: [u8; 0x40c0 - 0x3ca0 - 72],
    pub checks: [u8; 16],
}

/// Reply payloads are opaque. Their destructor stays external, so the
/// cleanup path can itself unwind.
pub struct Owned(u64);
impl Drop for Owned {
    fn drop(&mut self) {
        release(self)
    }
}
#[repr(u16)]
/// Several owning variants keep its drop glue out of line, as the target calls
/// 0x2df6730 after converting an error. The variants themselves are not known.
pub enum ActionError {
    Payload(Owned) = 0,
    Other(Owned) = 1,
    Message(String) = 2,
    Pair(Owned, Vec<u64>) = 3,
    Expired = 0xd0,
    Opaque([MaybeUninit<u128>; 6]) = 417,
}
#[repr(u8)]
/// No drop glue: the target passes the reply slot to 0x36aec00 by address and
/// runs no destructor afterwards.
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
    Unit = 14,
}
pub type Reply = Result<Success, ActionError>;
/// Tags 0..14 are a finished reply, 15 continues and 16 is an error.
pub type Early = Result<Option<Success>, ActionError>;

/// The action owns heap data in the node: its drop glue at 0x277eab0 runs on
/// the unwind path. The body is opaque here. A leading byte with more
/// invalid values than the converted reply tag puts the action first in Receipt.
#[repr(C, align(8))]
pub struct Action {
    tag: bool,
    body: [u8; 0xef],
}
impl Drop for Action {
    #[inline(never)]
    fn drop(&mut self) {
        release_action(self)
    }
}

impl Exchange {
    fn empty() -> Self {
        Exchange {
            sequence: None,
            _a: [0; 0x40],
            dispatches: 0,
            _b: [0; 8],
            clock: Clock::default(),
            _c: [0; 12],
            active: false,
            _d: [0; 0x968 - 0x79],
            usage: IndexMap::with_hasher(SipState::default()),
            _e: [0; 0x3858 - 0x968 - 72],
            settings: Settings { words: [0; 7], flag: false },
            _f: [0; 0x3ca0 - 0x3858 - 64],
            alias_table: IndexMap::with_hasher(SipState::default()),
            _g: [0; 0x40c0 - 0x3ca0 - 72],
            checks: [0; 16],
        }
    }

    /// Charge four extra units per unit of weight and stamp the block clock.
    /// On overflow the compiled code selects the saturated sum a second time.
    #[inline(always)]
    fn charge(&mut self, key: UsageKey, action: &Action) {
        let extra = weight(action).saturating_mul(4);
        let row = self.usage.entry(key).or_default();
        let (sum, overflow) = row.weight.overflowing_add(extra);
        row.weight = if overflow { row.weight.saturating_add(extra) } else { sum };
        row.charged = self.clock;
    }

    /// A nested call leaves the counter and the active byte alone.
    #[inline(always)]
    fn dispatch(&mut self, user: User, action: &Action, nested: bool) -> Reply {
        if nested {
            return router(self, &user, action);
        }
        self.dispatches = self.dispatches.saturating_add(1);
        self.active = true;
        let reply = router(self, &user, action);
        self.active = false;
        reply
    }
}

#[inline(never)]
fn router(ex: &mut Exchange, user: &User, action: &Action) -> Reply {
    central(ex, user, action)
}

/// Other uses of both maps, as in the node. With several callers the raw
/// lookup and or_default stay out of line.
#[inline(never)]
fn other_usage(m: &mut IndexMap<UsageKey, Usage, SipState>, key: UsageKey) {
    m.entry(key).or_default().weight = 5;
    m.entry(UsageKey([3; 20])).or_default().first = 5;
    black_box(m.get(black_box(&key)));
    black_box(m.get_mut(black_box(&key)));
    black_box(m.get_index_of(black_box(&key)));
    black_box(m.get_full(&key));
    black_box(m.insert(key, Usage::default()));
    black_box(m.contains_key(&key));
    black_box(m.swap_remove(&key));
    black_box(m.shift_remove(&key));
}
