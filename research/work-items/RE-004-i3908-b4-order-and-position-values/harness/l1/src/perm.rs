#![forbid(unsafe_code)]
//! Per-user permission book held by the state.

use crate::book::Book;
use crate::err::L1Err;
use crate::volume::User;

/// Two-byte book value read by the gate: byte 0 is a three-state tag, 2 meaning absent;
/// byte 1 is a flag. Field names and meanings are inferred; repr C keeps the observed order.
#[derive(Clone, Copy)]
#[repr(C)]
pub struct Perm {
    pub a: Option<bool>,
    pub b: bool,
}

/// Element of the per-dex state vector, 0x510 B in the target. Only the observed offsets
/// are modelled: index at +0x50, cfg at +0x378 with niche i64::MIN, book at +0x408 with
/// Small = VecDeque capacity, Large = i64::MIN and None = i64::MIN + 1.
#[repr(C)]
pub struct State {
    pub pad0: [u64; 10],
    pub index: u64,
    pub pad1: [u64; 100],
    pub cfg: Option<Vec<u64>>,
    pub pad2: [u64; 15],
    pub book: Option<Book<User, Perm>>,
}

pub struct Limits {
    pub pad: [u64; 3],
    pub max_users: usize,
}

impl State {
    /// A user passes when cfg or book is absent, or when the book holds the user with a tag
    /// other than 2 and the flag set. It sits in its own module so that ThinLTO reaches
    /// BTreeMap search_tree one import level deeper and leaves it out of line, as in the target.
    pub fn gate(&self, user: User) -> Result<(), L1Err> {
        if let (Some(_), Some(book)) = (&self.cfg, &self.book) {
            let ok = book.get(&user).is_some_and(|p| p.a.is_some() && p.b);
            if !ok {
                return Err(L1Err::NotPermitted);
            }
        }
        Ok(())
    }
}

/// 20-byte system address: tag byte 0x40, eleven zero bytes, then the big-endian index.
/// The target loads and byte-swaps the index before it stores the zero runs.
pub fn system_addr(index: u64) -> User {
    let be = index.to_be_bytes();
    let mut addr = [0u8; 20];
    addr[0] = 0x40;
    addr[12..].copy_from_slice(&be);
    addr
}
