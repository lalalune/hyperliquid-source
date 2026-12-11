//! Thread-local lock identity lookup. Field names describe the compared values.
//! The caller-supplied key entry and the enabled entry both borrow the row vector.

use std::{cell::RefCell, thread::LocalKey};

#[derive(Clone, Copy)]
#[repr(C)]
pub struct Identity {
    pub bytes: &'static [u8],
    pub word: u32,
    pub token: u64,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct HeldRow {
    pub identity: Identity,
    /// The lookup steps over these bytes without inspecting their contents.
    pub context: [u64; 3],
}

#[repr(C)]
pub struct Query {
    pub identity: Identity,
    pub enabled: u8,
}

thread_local! {
    pub static HELD: RefCell<Vec<HeldRow>> = const { RefCell::new(Vec::new()) };
}

#[inline(always)]
fn scan(rows: &RefCell<Vec<HeldRow>>, key: &Identity) -> bool {
    rows.borrow().iter().any(|row| {
        row.identity.token == key.token
            && row.identity.word == key.word
            && row.identity.bytes == key.bytes
    })
}

/// The enabled byte is tested before accessing the per-thread state.
pub fn contains(query: &Query) -> bool {
    query.enabled == 1 && HELD.with(|rows| scan(rows, &query.identity))
}

/// Query a caller-supplied thread-local vector directly, without an enable flag.
pub fn contains_in(storage: &'static LocalKey<RefCell<Vec<HeldRow>>>, key: &Identity) -> bool {
    storage.with(|rows| scan(rows, key))
}
