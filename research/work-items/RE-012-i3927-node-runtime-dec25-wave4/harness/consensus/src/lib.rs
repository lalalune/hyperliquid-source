//! The addresses a node trusts its peers at. #115 reaches both functions through GOT slots; their bodies are stand-ins.
use base::l1_map::{Iter, L1Map};
use std::collections::BTreeSet;
use std::hint::black_box;
use std::net::Ipv4Addr;

pub type Address = [u8; 20];

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Chain {
    A,
    B,
    C,
    D,
}

/// The map is wrapped in a struct, so its clone has one more level than the enum's.
#[derive(Clone)]
pub struct Ips(L1Map<Address, Ipv4Addr>);
pub struct IpsIter<'a>(Iter<'a, Address, Ipv4Addr>);
impl<'a> Iterator for IpsIter<'a> {
    type Item = (&'a Address, &'a Ipv4Addr);
    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }
}
impl Ips {
    /// Not `#[inline]`: it is inlined only by ThinLTO.
    pub fn iter(&self) -> IpsIter<'_> {
        IpsIter(self.0.iter())
    }
}

/// 104 bytes. The element type of the third set is a stand-in.
#[derive(Clone)]
#[repr(C)]
pub struct NodeIps {
    pub ips: Ips,
    pub first: BTreeSet<Address>,
    pub second: BTreeSet<Address>,
    pub third: BTreeSet<(u64, Vec<u8>)>,
}
pub struct Staking(pub [u64; 8]);

unsafe extern "Rust" {
    fn node_ips(chain: Chain, staking: &Staking) -> NodeIps;
}
#[inline(never)]
pub fn computed_ips(chain: Chain, staking: &Staking, extra: &Option<u8>) -> NodeIps {
    black_box(extra);
    unsafe { node_ips(chain, staking) }
}
impl NodeIps {
    #[inline(never)]
    pub fn filtered<L>(mut self, chain: Chain, lock: &L, report: bool) -> NodeIps {
        black_box((&mut self, chain, lock as *const L, report));
        self
    }
}
