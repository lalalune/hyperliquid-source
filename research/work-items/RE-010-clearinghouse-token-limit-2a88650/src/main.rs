// MIT. Inferred projections for the clearinghouse token limit.
#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::{allocate, allocation_failed, available, report};

use std::collections::{BTreeMap, VecDeque};
use std::panic::Location;
use std::sync::LazyLock;

type Address = [u8; 20];

#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Opaque([u128; 6]) = 0,
    Missing = 0x156,
    Last = 0x1a1,
}

// Keep a separate, potentially unwinding drop call for the eager error.
mod destructor {
    use super::*;
    #[cfg(not(test))]
    fn opaque_drop(_: &mut Error) {}
    impl Drop for Error {
        #[inline(never)]
        fn drop(&mut self) {
            #[cfg(test)]
            tests::record_missing(self);
            #[cfg(not(test))]
            std::hint::black_box(opaque_drop as fn(&mut Error))(self);
        }
    }
}

#[repr(C)]
pub struct House {
    data: [u64; 11],
    token: u64,
    pad: [u64; 99],
    cap_marker: i64,
    pad2: [u64; 33],
    total: u64,
    pad3: [u64; 3],
    used: i64,
    pad4: [u8; 89],
    flag: u8,
    tail: [u8; 6],
}

#[repr(C)]
pub struct Exchange {
    pad: [u64; 126],
    ledger: Ledger,
    houses: Vec<House>,
}

#[derive(Default, Copy, Clone)]
#[repr(C)]
pub struct Balance(pub u64, pub u64, pub u64);

type Rows = VecDeque<(u64, Balance)>;

pub enum Map {
    Small(Rows),
    Tree(BTreeMap<u64, Balance>),
}

#[repr(C)]
pub struct Account {
    balances: Map,
    pad: [u64; 6],
}

static EMPTY: LazyLock<Account> = LazyLock::new(|| Account {
    balances: Map::Small(VecDeque::new()),
    pad: [0; 6],
});

#[inline(never)]
#[no_mangle]
pub fn search(rows: &Rows, key: &u64) -> Result<usize, usize> {
    #[cfg(test)]
    if tests::bad_index() {
        return Ok(rows.len());
    }
    let mut lo = 0;
    let mut hi = rows.len();
    while lo < hi {
        let mid = lo.midpoint(hi);
        let Some(v) = rows.get(mid) else { break };
        match v.0.cmp(key) {
            std::cmp::Ordering::Equal => return Ok(mid),
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
        }
    }
    Err(lo)
}

// Only the lookup boundary is in scope. Model a collection of 112-byte
// entries with the key at +88. Indexing inside the callee is independent.
#[repr(C)]
pub struct Entry {
    account: Account,
    reserved: u64,
    key: Address,
}

#[repr(C)]
pub struct Ledger {
    entries: Vec<Entry>,
    reserved: [u64; 485],
}

#[inline(never)]
#[no_mangle]
pub fn account<'a>(ledger: &'a Ledger, key: &Address) -> Option<&'a Account> {
    ledger
        .entries
        .iter()
        .find(|e| &e.key == key)
        .map(|e| &e.account)
}

// The allocator returns null or storage compatible with String for size bytes.
#[cfg(not(test))]
extern "Rust" {
    fn available(house: &House, key: &Address, mode: u8, flag: u8) -> i64;
    fn report(mode: u8, location: &'static Location<'static>);
    fn allocation_failed(align: usize, size: usize) -> !;
    fn allocate(size: usize) -> *mut u8;
}

impl Exchange {
    fn house(&self, i: usize) -> &House {
        self.houses.get(i).ok_or(Error::Missing).unwrap()
    }
}

#[repr(C, align(16))]
struct Failure {
    tag: u16,
    message: String,
    other: std::mem::MaybeUninit<[u8; 80]>,
}

#[inline(never)]
#[no_mangle]
fn discard_failure(error: Failure) {
    #[cfg(test)]
    tests::record_failure(&error);
    #[cfg(not(test))]
    drop(error);
}

// Model the allocation boundary explicitly so a null result has its own path.
fn mismatch() -> Failure {
    let msg = "token mismatch";
    // Copy the entire UTF-8 literal into fresh storage, then transfer ownership.
    unsafe {
        let ptr = allocate(msg.len());
        if ptr.is_null() {
            allocation_failed(1, msg.len());
        }
        ptr.copy_from_nonoverlapping(msg.as_ptr(), msg.len());
        Failure {
            tag: 0x17d,
            message: String::from_raw_parts(ptr, msg.len(), msg.len()),
            other: std::mem::MaybeUninit::uninit(),
        }
    }
}

#[repr(C)]
pub struct Mode(pub bool, pub [u8; 7]);

#[no_mangle]
pub fn resolve(ex: &Exchange, key: &Address, token: u64, base: Mode, index: usize) -> u64 {
    let house = ex.house(index);
    // Only the sentinel suppresses the checked conversion and cap.
    let cap = if house.cap_marker == i64::MIN {
        None
    } else {
        let total = i64::try_from(house.total).unwrap();
        let diff = total.checked_sub(house.used).unwrap_or_else(|| {
            std::hint::cold_path();
            unsafe { report(0, Location::caller()) };
            total.saturating_sub(house.used)
        });
        Some(diff.max(0) as u64)
    };
    let amount = if base.0 {
        if token != ex.house(0).token {
            discard_failure(mismatch());
            return 0;
        }
        let h = ex.house(0);
        unsafe { available(h, key, 4, h.flag) }.max(0) as u64
    } else {
        let acc = account(&ex.ledger, key).unwrap_or(&EMPTY);
        let balance = get_balance(acc, token);
        balance.0.checked_sub(balance.1).unwrap_or_else(|| {
            unsafe { report(0, Location::caller()) };
            0
        }) / 100
    };
    cap.map_or(amount, |c| c.min(amount))
}

fn get_balance(acc: &Account, token: u64) -> Balance {
    match &acc.balances {
        Map::Small(rows) => search(rows, &token)
            .ok()
            .and_then(|i| rows.get(i))
            .map(|v| &v.1),
        Map::Tree(tree) => tree.get(&token),
    }
    .copied()
    .unwrap_or_default()
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Mode>() == 8);
    assert!(size_of::<House>() == 0x510);
    assert!(offset_of!(House, token) == 0x58);
    assert!(offset_of!(House, cap_marker) == 0x378);
    assert!(offset_of!(House, total) == 0x488);
    assert!(offset_of!(House, used) == 0x4a8);
    assert!(offset_of!(House, flag) == 0x509);
    assert!(offset_of!(Exchange, ledger) == 0x3f0);
    assert!(offset_of!(Exchange, houses) == 0x1330);
    assert!(size_of::<Account>() == 80);
    assert!(size_of::<Entry>() == 112);
    assert!(offset_of!(Entry, key) == 88);
    assert!(size_of::<(u64, Balance)>() == 32);
    assert!(offset_of!((u64, Balance), 1) == 8);
    assert!(size_of::<Error>() == 112);
    assert!(size_of::<Failure>() == 112);
    assert!(offset_of!(Failure, message) == 8);
};

fn main() {}
