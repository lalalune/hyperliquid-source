//! Independent clean-room Rust reconstruction for Node #115 `node-runtime` Batch 1:
//! - 0x14c4570 (465 B): connections/quorum 2-signer lazy quorum policy builder
//! - 0x14c4020 (1,351 B): connections/quorum 5-signer lazy quorum policy builder
//! - 0x3ced0f0 (517 B): home_node validator profile signer lookup with L1Error drop
//!
//! The allocator shim forwards to prefixed jemalloc symbols matching tikv-jemallocator;
//! compiled to a cdylib for static machine-code verification only (never executed).

use std::alloc::{GlobalAlloc, Layout};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

unsafe extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

#[inline]
fn layout_to_flags(align: usize, size: usize) -> i32 {
    if align <= 16 && align <= size {
        0
    } else {
        align.trailing_zeros() as i32
    }
}

pub struct Je;

unsafe impl GlobalAlloc for Je {
    #[inline]
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let f = layout_to_flags(l.align(), l.size());
        unsafe {
            if f == 0 {
                _rjem_malloc(l.size())
            } else {
                _rjem_mallocx(l.size(), f)
            }
        }
    }

    #[inline]
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { _rjem_sdallocx(p, l.size(), layout_to_flags(l.align(), l.size())) }
    }
}

#[global_allocator]
static ALLOC: Je = Je;

// ---------------------------------------------------------------------------
// 1 & 2. 0x14c4570 (465 B) & 0x14c4020 (1,351 B): quorum signer policy builders
// ---------------------------------------------------------------------------

pub struct QuorumPolicy {
    pub signers: BTreeSet<[u8; 20]>,
    pub numerator: usize,
    pub denominator: usize,
}

const QUORUM_2_SIGNERS: [[u8; 20]; 2] = [
    [
        0x5f, 0xd0, 0x3b, 0x40, 0xf2, 0x7b, 0xfb, 0x3b, 0xa5, 0xcd, 0xd1, 0x0b, 0xd7, 0x0f, 0x8d,
        0xb3, 0x3a, 0x88, 0xa0, 0x52,
    ],
    [
        0xde, 0x6d, 0x9d, 0xe3, 0xe0, 0x45, 0x44, 0x5d, 0xf6, 0x68, 0x94, 0xa8, 0xef, 0x2b, 0xfd,
        0xef, 0x5d, 0x49, 0x7f, 0x08,
    ],
];

#[no_mangle]
#[inline(never)]
pub fn quorum_policy_2_14c4570() -> QuorumPolicy {
    let mut signers = BTreeSet::new();
    for addr in QUORUM_2_SIGNERS {
        signers.insert(addr);
    }
    QuorumPolicy {
        signers,
        numerator: 1,
        denominator: 1,
    }
}

const Q5_0: [u8; 20] = [
    0x25, 0x72, 0xe7, 0x58, 0x76, 0x17, 0x3e, 0x88, 0x92, 0xc7, 0x64, 0x37, 0xab, 0xc0, 0xdb, 0xcc,
    0x41, 0xe7, 0x13, 0x97,
];
const Q5_1: [u8; 20] = [
    0x84, 0xee, 0x01, 0xf9, 0xf3, 0x72, 0xd4, 0x52, 0x9c, 0xfe, 0x9e, 0x88, 0x39, 0x41, 0xa8, 0x0a,
    0x2c, 0x99, 0xb6, 0xa7,
];
const Q5_2: [u8; 20] = [
    0x34, 0x7e, 0x6c, 0x73, 0x76, 0xd3, 0x3a, 0x5c, 0x6c, 0x1d, 0x0d, 0xfe, 0x60, 0x6a, 0x49, 0x02,
    0xeb, 0x87, 0xcc, 0x86,
];
const Q5_3: [u8; 20] = [
    0xb9, 0x31, 0x0f, 0xf6, 0xca, 0xa9, 0x8c, 0xba, 0x94, 0x42, 0xb3, 0x66, 0x38, 0x76, 0xcb, 0xab,
    0xab, 0x0b, 0x5a, 0xc6,
];
const Q5_4: [u8; 20] = [
    0xbd, 0xca, 0xe9, 0x9d, 0xbc, 0x8f, 0xf0, 0x81, 0xdd, 0x36, 0xf3, 0x95, 0xb0, 0x56, 0x87, 0xae,
    0x71, 0x0b, 0xed, 0x49,
];

#[no_mangle]
#[inline(never)]
pub fn quorum_policy_5_14c4020() -> QuorumPolicy {
    let mut signers = BTreeSet::new();
    signers.insert(Q5_0);
    signers.insert(Q5_1);
    signers.insert(Q5_2);
    signers.insert(Q5_3);
    signers.insert(Q5_4);
    QuorumPolicy {
        signers,
        numerator: 1,
        denominator: 1,
    }
}

// ---------------------------------------------------------------------------
// 3. 0x3ced0f0 (517 B): home_node validator profile signer lookup
// ---------------------------------------------------------------------------

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

impl<K: Ord, V> L1Map<K, V> {
    #[inline]
    pub fn get(&self, k: &K) -> Option<&V> {
        match self {
            Self::Small(v) => v
                .binary_search_by(|(ek, _)| ek.cmp(k))
                .ok()
                .and_then(|i| v.get(i).map(|(_, val)| val)),
            Self::Large(m) => m.get(k),
        }
    }
}

#[repr(C)]
pub struct ValidatorProfile {
    pub head: [u8; 0x3c],
    pub signer: [u8; 20],
    pub tail: [u64; 1],
}

#[repr(C)]
pub struct HomeNodeProfiles {
    pub pad: [u8; 0xd0],
    pub profiles: L1Map<[u8; 20], ValidatorProfile>,
}

pub struct DropHolder(pub String);
impl Drop for DropHolder {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&mut self.0);
    }
}

#[repr(u16)]
pub enum L1Error {
    V0(DropHolder, u128, [u64; 8]) = 0,
    V1(DropHolder, String) = 1,
    V2(Vec<String>, String) = 2,
    V3(String, String, String) = 3,
    V4(DropHolder, Vec<u8>) = 4,
    V5(DropHolder, Vec<u64>) = 5,
    MissingProfile = 0x95,
    MaxVariant = 300,
}

#[no_mangle]
#[inline(never)]
pub fn home_node_signer_lookup_3ced0f0(
    state: &&&HomeNodeProfiles,
    addr: &[u8; 20],
) -> Option<[u8; 20]> {
    state
        .profiles
        .get(addr)
        .ok_or(L1Error::MissingProfile)
        .map(|p| p.signer)
        .ok()
}
