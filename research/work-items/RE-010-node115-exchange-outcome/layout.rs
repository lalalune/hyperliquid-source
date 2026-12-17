//! ABI experiment for impl_outcome.rs. Only emit an object.
#![forbid(unsafe_code)]
use std::collections::BTreeSet;

type Address = [u8; 20];

#[repr(C)]
pub struct Owner<const BEFORE_SET: usize> {
    header: [u8; 0x2a8],
    marked: bool,
    reserved: [u8; BEFORE_SET],
    affected: BTreeSet<Address>,
}

// The opaque payload constrains the return ABI to the 112 bytes copied
// by the caller. Only the two result tags are observed on these paths.
#[repr(u16)]
pub enum Failure {
    Other([u128; 6]) = 0,
    Rejected = 0x155,
    Last = 0x1a1,
}

#[inline(never)]
fn track(store: &mut BTreeSet<Address>, user: Address) -> bool {
    store.insert(user)
}

impl<const GAP: usize> Owner<GAP> {
    #[inline(never)]
    pub fn record(&mut self, who: &Option<Address>, status: u8) -> Result<(), Failure> {
        if status == 0x25 {
            return Ok(());
        }
        self.marked = true;
        outcome_stub::report(4);
        if let Some(user) = who {
            if user.iter().fold(0, |acc, byte| acc | byte) != 0 {
                track(&mut self.affected, *user);
            }
        }
        Err(Failure::Rejected)
    }
}

type Small = Owner<{ 0xb78 - 0x2a9 }>;
type Large = Owner<{ 0x16e8 - 0x2a9 }>;

fn main() {
    std::hint::black_box(Small::record as fn(&mut Small, _, _) -> _);
    std::hint::black_box(Large::record as fn(&mut Large, _, _) -> _);
}
