//! Clean-room rebuild of node 115 FDE 0x2c55890 (395 B): the l1/dex_registry method that records a deployer
//! label for a user, in the copy whose crate has only the state layout with clearinghouses at +0x7c0.
//! Same method as RE-007-node115-dex-registry-deployer-label (0x55c8c60/0x55c8e20, 439 B); here
//! VacantEntry::insert stays out of line (0x26f7950) because insert_unique has a single caller.
//! Offsets, constants, strings and call shapes are read from the target disassembly; names and types are
//! invented (MIT).
#![allow(dead_code)]
use indexmap::map::Entry;
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use support::{Ch, Engine};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 20-byte address, hashed with one 20-byte write (no length prefix).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct H160(pub [u8; 20]);
impl Hash for H160 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// Error enum, u16 tag: 0xee = static message, 0x108 = state frozen. The other variants only give it
/// the size and the Ok niche 0x1a2 seen in the target.
#[repr(u16)]
pub enum L1Error {
    Pad([u64; 15]) = 0,
    Msg(&'static str) = 0xee,
    Frozen = 0x108,
    Last = 0x1a1,
}

#[repr(C)]
pub struct St {
    _p: [u8; 0x90],
    pub eng: Engine,
    _q: [u8; 0x2b0 - 0xa8],
    pub labels: IndexMap<H160, String>,
    _r: [u8; 0x7c0 - 0x2f8],
    pub chs: Vec<Ch>,
    _s: [u8; 0x42ac - 0x7d8],
    pub frozen: bool,
}

impl St {
    pub fn set_label(&mut self, user: H160, label: String) -> Result<(), L1Error> {
        let eng = &self.eng;
        if self.frozen {
            return Err(L1Error::Frozen);
        }
        if support::label_taken(&label, &self.chs, eng) {
            return Err(L1Error::Msg("duplicate deployer label"));
        }
        match self.labels.entry(user) {
            Entry::Occupied(_) => return Err(L1Error::Msg("deployer label already set")),
            Entry::Vacant(v) => {
                v.insert(label);
            }
        }
        Ok(())
    }
}

/// One other user of the map, a lookup (the target has IndexMap::get 0x2b6e470 with RawTable::find 0x26fe810
/// shared by it and this method). Build device: it keeps hash and find out of line.
pub fn get<'a>(m: &'a IndexMap<H160, String>, u: &H160) -> Option<&'a String> {
    m.get(u)
}

fn main() {
    // Taken by address, so the method keeps the external calling convention (sret returned in rax).
    std::hint::black_box(St::set_label as fn(_, _, _) -> _);
    std::hint::black_box(get as fn(_, _) -> _);
}
