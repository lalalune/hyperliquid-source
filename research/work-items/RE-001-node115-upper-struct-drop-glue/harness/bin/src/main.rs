//! Project-authored layout probes (MIT) for drop glue of first-party structs in node #115.
//! Each type is a layout-equivalent representative of one masked FDE shape class: field
//! offsets, element sizes and the order of the drop calls are taken from the target bytes;
//! names and payload types are stand-ins. No field is read; only the drop glue is compared.
use core::hint::black_box;
use std::collections::{BTreeMap, VecDeque};

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

pub struct DropLeaf<const N: usize> {
    pub bytes: [u8; N],
}

impl<const N: usize> Drop for DropLeaf<N> {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(false) {
            panic!("unwind");
        }
        black_box(&mut self.bytes);
    }
}

/// Class A (0x5b16590 shape): two byte buffers, a word, a BTreeMap at 0x38.
#[repr(C)]
pub struct SA<K, V> {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    pub c: u64,
    pub m: BTreeMap<K, V>,
}

/// Class B (0x5b25a20 shape): byte buffer at 0, byte buffer at 0x18, L1Map at 0x30 whose rows
/// need drop; drop order a, l, b (declaration order), layout chosen by rustc.
pub struct SB<K, V> {
    pub a: Vec<u8>,
    pub l: L1Map<K, V>,
    pub b: Vec<u8>,
}

/// Class C (0x3d10f10 shape): byte buffer at 0, buffer of 16-byte rows at 0x18.
#[repr(C)]
pub struct SC {
    pub a: Vec<u8>,
    pub b: Vec<[u8; 16]>,
}

/// Class D (0x3f437c0 shape): buffer of 8-byte rows at 0x30, optional buffer of 32-byte rows at 0x58.
#[repr(C)]
pub struct SD {
    pub head: [u64; 6],
    pub v: Vec<[u8; 8]>,
    pub mid: [u64; 2],
    pub o: Option<Vec<[u8; 32]>>,
}

/// Class E (0x3cf0380 shape): a buffer of 192-byte rows whose drop is large enough that
/// <Vec<T> as Drop>::drop stays out of line.
pub struct RowE {
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    pub c: DropLeaf<144>,
}

pub struct SE {
    pub v: Vec<RowE>,
}

/// Class F (0x3d10d00 shape): two plain words, then six optional byte buffers at 0x10 to 0x88.
#[repr(C)]
pub struct SF {
    pub head: [u64; 2],
    pub a: Option<Vec<u8>>,
    pub b: Option<Vec<u8>>,
    pub c: Option<Vec<u8>>,
    pub d: Option<Vec<u8>>,
    pub e: Option<Vec<u8>>,
    pub f: Option<Vec<u8>>,
}

#[inline(never)]
pub fn keep<T>() {
    let f: unsafe fn(*mut T) = core::ptr::drop_in_place::<T>;
    black_box(f);
}

pub fn run() {
    keep::<SA<[u8; 8], [u8; 8]>>();
    keep::<BTreeMap<[u8; 8], [u8; 8]>>();
    keep::<SB<[u8; 8], DropLeaf<40>>>();
    keep::<BTreeMap<[u8; 8], DropLeaf<40>>>();
    keep::<VecDeque<([u8; 8], DropLeaf<40>)>>();
    keep::<SC>();
    keep::<SD>();
    keep::<SE>();
    keep::<Vec<RowE>>();
    keep::<SF>();
}

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    run();
}
