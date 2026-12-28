// SPDX-License-Identifier: MIT
// Static ABI probe for node #115 at 0x56471b0. Never linked or run.
// The compiler prepends wave 31's 72-byte NodeError layout.
#[allow(unsafe_op_in_unsafe_fn)]
mod jem_shim;
#[global_allocator]
static ALLOC: jem_shim::Jemalloc = jem_shim::Jemalloc;
mod l1_map;
use l1_map::L1Map;
use std::{
    collections::{BTreeSet, btree_map, vec_deque},
    sync::LazyLock,
};
type Key = [u8; 20];
#[repr(transparent)]
// Keep the two map destructor instantiations distinct, as in the object.
pub struct FirstKey(Key);
type Sig = [u64; 9];
type Hash = [u8; 32];
#[repr(C)]
pub struct Policy {
    pad: [u64; 2],
    local: L1Map<Key, Key>,
    fraction: f64,
}
#[repr(C)]
pub struct Input {
    first: L1Map<FirstKey, Sig>,
    second: L1Map<Key, Sig>,
    digest: Hash,
}
#[repr(C)]
struct Msg {
    height: u64,
    digest: Hash,
}
pub enum Iter<K> {
    Small(vec_deque::IntoIter<(K, Sig)>),
    Large(btree_map::IntoIter<K, Sig>),
}
#[repr(C)]
struct Scan<'a> {
    iter: Iter<Key>,
    local: &'a L1Map<Key, Key>,
    height: &'a u64,
    digest: &'a Hash,
}
impl<K> IntoIterator for L1Map<K, Sig> {
    type Item = (K, Sig);
    type IntoIter = Iter<K>;
    fn into_iter(self) -> Iter<K> {
        match self {
            Self::Small(m) => Iter::Small(m.into_iter()),
            Self::Large(m) => Iter::Large(m.into_iter()),
        }
    }
}
impl<K> Iterator for Iter<K> {
    type Item = (K, Sig);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Small(m) => m.next(),
            Self::Large(m) => m.next(),
        }
    }
}
unsafe extern "Rust" {
    fn vote(m: &Msg) -> Hash;
    fn values(it: Iter<FirstKey>) -> Vec<Sig>;
    fn first_list(chain: u8, signatures: &[Sig], message: &Hash) -> bool;
    fn matched(scan: Scan) -> BTreeSet<Key>;
}
// Only the Once field at +24 and the call shape are observed.
static REPORT: LazyLock<[u64; 3]> = LazyLock::new(|| [0; 3]);
#[unsafe(no_mangle)]
/// # Safety
/// Requires the four external Rust helpers with the layouts below.
pub unsafe fn check_maps(
    chain: u8,
    height: u64,
    input: Input,
    policy: &Policy,
) -> Result<(), NodeError> {
    let digest = input.digest;
    let Input { first, second, .. } = input;
    let msg = unsafe { vote(&Msg { height, digest }) };
    let it = first.into_iter();
    let v = unsafe { values(it) };
    if !unsafe { first_list(chain, &v, &msg) } {
        return Err(NodeError::U3D);
    }
    let local = &policy.local;
    let fraction = policy.fraction;
    let keys = unsafe {
        matched(Scan {
            iter: second.into_iter(),
            local,
            height: &height,
            digest: &digest,
        })
    };
    if fraction != 0.0 && fraction * (local.len() as f64) >= keys.len() as f64 {
        return Err(NodeError::U3D);
    }
    LazyLock::force(&REPORT);
    Ok(())
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Result<(), NodeError>>() == 72);
    assert!(size_of::<Msg>() == 40);
    assert!(size_of::<Input>() == 96 && offset_of!(Input, digest) == 64);
    assert!(size_of::<(FirstKey, Sig)>() == 96 && size_of::<(Key, Sig)>() == 96);
    assert!(size_of::<Iter<FirstKey>>() == 72 && size_of::<Iter<Key>>() == 72);
    assert!(offset_of!(Policy, local) == 16 && offset_of!(Policy, fraction) == 48);
    assert!(size_of::<Scan>() == 96 && offset_of!(Scan, local) == 72);
    assert!(offset_of!(Scan, height) == 80 && offset_of!(Scan, digest) == 88);
};
