// MIT. Inferred clearinghouse and account projections.
use std::collections::{BTreeMap, VecDeque};
type Address = [u8; 20];
#[repr(u16)]
#[derive(Debug)]
pub enum Error {
    Opaque([u128; 6]) = 0,
    Restricted = 0x15,
    Insufficient = 0x34,
    Invalid = 0x106,
    Missing = 0x156,
    Last = 0x1a1,
}
#[cfg(test)]
mod tests;
#[cfg(test)]
use tests::{allowed, automatic, available};

// Keep the modeled drop opaque and capable of unwinding.
mod destructor {
    use super::*;
    #[cfg(not(test))]
    fn opaque_drop(_: &mut Error) {}
    impl Drop for Error {
        #[inline(never)]
        fn drop(&mut self) {
            #[cfg(test)]
            tests::record_drop(self);
            #[cfg(not(test))]
            std::hint::black_box(opaque_drop as fn(&mut Error))(self);
        }
    }
}
#[repr(C)]
pub struct Account {
    data: [u64; 22],
    tail: [u8; 7],
    enabled: bool,
}
type Rows = VecDeque<(Address, Account)>;
pub enum Map {
    Small(Rows),
    Tree(BTreeMap<Address, Account>),
}
#[repr(C)]
pub struct House {
    data: [u64; 11],
    asset: u64,
    tail: [u64; 150],
}
#[repr(C)]
pub struct Exchange {
    data: [u64; 16],
    ledger: [u64; 598],
    houses: Vec<House>,
    more: [u64; 72],
    accounts: Map,
}
pub enum Request {
    Debit(u64),
    Credit(u64),
    Auto,
}
mod deque {
    use super::*;
    #[inline(never)]
    #[no_mangle]
    pub fn search(rows: &Rows, key: &Address) -> Result<usize, usize> {
        #[cfg(test)]
        if tests::bad_index() {
            return Ok(rows.len());
        }
        rows.binary_search_by(|v| v.0.cmp(key))
    }
}
use deque::search;

// Only the call sites are reconstructed. Tests supply local fixtures.
#[cfg(not(test))]
extern "Rust" {
    fn automatic(house: &House, key: Address, mode: u8) -> i64;
    fn available(house: &House, key: &Address) -> u64;
    fn allowed(ledger: &[u64; 598], key: &Address, asset: u64, amount: u64) -> bool;
}
#[no_mangle]
pub fn resolve(
    ex: &Exchange,
    index: usize,
    key: Address,
    req: Request,
) -> Result<(u64, u64, i64), Error> {
    let house = ex.houses.get(index).ok_or(Error::Missing).unwrap();
    let asset = house.asset;
    // The lookup has its own key copy. Later checks borrow the original.
    let account = {
        let copy = key;
        match &ex.accounts {
            Map::Small(rows) => match search(rows, &copy) {
                Ok(i) => match rows.get(i) {
                    Some(row) => Some(&row.1),
                    None => {
                        std::hint::cold_path();
                        None
                    }
                },
                Err(_) => {
                    std::hint::cold_path();
                    None
                }
            },
            Map::Tree(tree) => tree.get(&copy),
        }
    };
    if let Some(account) = account {
        if asset != 0 || !account.enabled {
            std::hint::cold_path();
            return Err(Error::Restricted);
        }
    }

    let qty = match req {
        Request::Auto => unsafe { automatic(house, key, 2) },
        Request::Debit(x) | Request::Credit(x) => i64::try_from(x).unwrap(),
    };
    let (scaled, overflow) = (qty as u64).overflowing_mul(100);
    let scaled = if qty > 0 { scaled } else { 0 };
    if (qty > 0) & overflow {
        std::hint::cold_path();
        return Err(Error::Invalid);
    }

    match req {
        Request::Auto => (),
        Request::Credit(x) => {
            if unsafe { available(house, &key) } < i64::try_from(x).unwrap() as u64 {
                return Err(Error::Insufficient);
            }
        }
        Request::Debit(_) => {
            if !unsafe { allowed(&ex.ledger, &key, asset, scaled) } {
                return Err(Error::Invalid);
            }
        }
    }

    Ok((asset, scaled, qty))
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Error>() == 112);
    assert!(size_of::<Result<(u64, u64, i64), Error>>() == 112);
    assert!(size_of::<House>() == 0x510);
    assert!(offset_of!(House, asset) == 0x58);
    assert!(offset_of!(Exchange, ledger) == 0x80);
    assert!(offset_of!(Exchange, houses) == 0x1330);
    assert!(offset_of!(Exchange, accounts) == 0x1588);
    assert!(size_of::<Account>() == 184);
    assert!(offset_of!(Account, enabled) == 183);
    assert!(size_of::<(Address, Account)>() == 208);
};
fn main() {}
