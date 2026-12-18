//! Clean-room rebuild of node 115 FDEs 0x55c8c60 (state with clearinghouses at +0x7c0) and 0x55c8e20
//! (state with clearinghouses at +0x1330): one l1/dex_registry method written out for two state layouts,
//! 439 B each (issue 3920), that records a deployer label for a user. Offsets, constants, strings and call shapes are read from the
//! target disassembly; names and types are invented (MIT).
#![allow(dead_code, unused_macros)]
use indexmap::map::Entry;
use indexmap::IndexMap;
use std::hash::{Hash, Hasher};
use support::{Ch, Engine};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// 20-byte address. The target hashes it with one 20-byte SipHasher13 write (no length prefix).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct H160(pub [u8; 20]);
impl Hash for H160 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}

/// Error enum, u16 tag: 0xee = static message, 0x108 = state frozen. The other variants only give
/// it the size and the Ok niche 0x1a2 seen in the target.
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
#[repr(C)]
pub struct St2 {
    _p: [u8; 0x90],
    pub eng: Engine,
    _q: [u8; 0x2b0 - 0xa8],
    pub labels: IndexMap<H160, String>,
    _r: [u8; 0x1330 - 0x2f8],
    pub chs: Vec<Ch>,
    _s: [u8; 0x4e1c - 0x1348],
    pub frozen: bool,
}

pub trait Host {
    fn frozen(&self) -> bool;
    fn eng(&self) -> &Engine;
    fn chs(&self) -> &Vec<Ch>;
    fn labels(&mut self) -> &mut IndexMap<H160, String>;
}
macro_rules! host {
    ($t:ty) => {
        impl Host for $t {
            #[inline(always)] fn frozen(&self) -> bool { self.frozen }
            #[inline(always)] fn eng(&self) -> &Engine { &self.eng }
            #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs }
            #[inline(always)] fn labels(&mut self) -> &mut IndexMap<H160, String> { &mut self.labels }
        }
    };
}
host!(St);
host!(St2);

macro_rules! set_label {
    ($t:ty) => {
        impl $t {
            pub fn set_label(&mut self, user: H160, label: String) -> Result<(), L1Error> {
                // The engine reference is taken before the flag test: the target computes &state+0x90 first.
                #[cfg(not(neg_late_eng))]
                let eng = &self.eng;
                if self.frozen {
                    return Err(L1Error::Frozen);
                }
                #[cfg(not(neg_late_eng))]
                let taken = support::label_taken(&label, &self.chs, eng);
                #[cfg(neg_late_eng)]
                let taken = support::label_taken(&label, &self.chs, &self.eng);
                if taken {
                    return Err(L1Error::Msg("duplicate deployer label"));
                }
                // An early return in the Occupied arm. A match that yields the Result as its value
                // (cfg neg_value_match) merges the label drops differently.
                #[cfg(not(neg_value_match))]
                match self.labels.entry(user) {
                    Entry::Occupied(_) => return Err(L1Error::Msg("deployer label already set")),
                    Entry::Vacant(v) => {
                        v.insert(label);
                    }
                }
                #[cfg(not(neg_value_match))]
                return Ok(());
                #[cfg(neg_value_match)]
                match self.labels.entry(user) {
                    Entry::Occupied(_) => Err(L1Error::Msg("deployer label already set")),
                    Entry::Vacant(v) => {
                        v.insert(label);
                        Ok(())
                    }
                }
            }
        }
    };
}
#[cfg(not(neg_generic))]
set_label!(St);
#[cfg(not(neg_generic))]
set_label!(St2);

/// The same body as one generic function over a Host trait with inlined accessors (cfg neg_generic).
#[cfg(neg_generic)]
mod generic {
    use super::*;
    pub trait Host {
        fn frozen(&self) -> bool;
        fn eng(&self) -> &Engine;
        fn chs(&self) -> &Vec<Ch>;
        fn labels(&mut self) -> &mut IndexMap<H160, String>;
    }
    macro_rules! host {
        ($t:ty) => {
            impl Host for $t {
                #[inline(always)] fn frozen(&self) -> bool { self.frozen }
                #[inline(always)] fn eng(&self) -> &Engine { &self.eng }
                #[inline(always)] fn chs(&self) -> &Vec<Ch> { &self.chs }
                #[inline(always)] fn labels(&mut self) -> &mut IndexMap<H160, String> { &mut self.labels }
            }
            impl $t {
                pub fn set_label(&mut self, user: H160, label: String) -> Result<(), L1Error> { set_label_generic(self, user, label) }
            }
        };
    }
    host!(St);
    host!(St2);
    #[inline(always)]
    pub fn set_label_generic<S: Host>(st: &mut S, user: H160, label: String) -> Result<(), L1Error> {
        if st.frozen() {
            return Err(L1Error::Frozen);
        }
        if support::label_taken(&label, st.chs(), st.eng()) {
            return Err(L1Error::Msg("duplicate deployer label"));
        }
        match st.labels().entry(user) {
            Entry::Occupied(_) => return Err(L1Error::Msg("deployer label already set")),
            Entry::Vacant(v) => {
                v.insert(label);
            }
        }
        Ok(())
    }
}

/// Other users of the same map, so that IndexMap::hash, RawTable::find and insert_unique keep several
/// callers and stay out of line as in the target (cfg neg_no_uses leaves them out).
#[cfg(not(neg_no_uses))]
pub mod uses {
    use super::*;
    pub fn get<'a>(m: &'a IndexMap<H160, String>, u: &H160) -> Option<&'a String> { m.get(u) }
    pub fn has(m: &IndexMap<H160, String>, u: &H160) -> bool { m.contains_key(u) }
    pub fn idx(m: &IndexMap<H160, String>, u: &H160) -> Option<usize> { m.get_index_of(u) }
    pub fn put(m: &mut IndexMap<H160, String>, u: H160, s: String) -> Option<String> { m.insert(u, s) }
    pub fn put2(m: &mut IndexMap<H160, String>, u: H160, s: String) { m.entry(u).or_insert(s); }
    pub fn del(m: &mut IndexMap<H160, String>, u: &H160) -> Option<String> { m.swap_remove(u) }

    pub fn keep() {
        use std::hint::black_box as b;
        b(get as fn(_, _) -> _);
        b(has as fn(_, _) -> _);
        b(idx as fn(_, _) -> _);
        b(put as fn(_, _, _) -> _);
        b(put2 as fn(_, _, _));
        b(del as fn(_, _) -> _);
    }
}

fn main() {
    // Taken by address, so both copies keep the external calling convention (sret returned in rax).
    std::hint::black_box(St::set_label as fn(_, _, _) -> _);
    std::hint::black_box(St2::set_label as fn(_, _, _) -> _);
    #[cfg(not(neg_no_uses))]
    uses::keep();
}
