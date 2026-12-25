// Clean-room reconstruction of the node 115 consensus timeout-certificate signature closure at 0x5942cc0.
// The closure builds SigningPayload::Timeout(Box<TimeoutPayload>) for one (signer, row) pair and asks the
// consensus verifier (0x57e8bd0, packet RE-008-i3926-signing-admit-timer-115) whether the signature holds,
// mapping false to ConsensusError tag 9 and true to Ok (tag 0x2e). Types other than TimeoutPayload, Sig72 and the
// L1Map niche are layout stand-ins. The allocator shim mirrors tikv-jemallocator with prefixed _rjem_* symbols.
// The final link fails on purpose (no jemalloc, no verifier): only the post-ThinLTO objects are compared.
use std::alloc::{GlobalAlloc, Layout};
use std::ffi::{c_int, c_void};

const ALIGNOF_MAX_ALIGN_T: usize = 16;
const MALLOCX_ZERO: c_int = 0x40;

extern "C" {
    #[link_name = "_rjem_malloc"]
    fn je_malloc(size: usize) -> *mut c_void;
    #[link_name = "_rjem_calloc"]
    fn je_calloc(number: usize, size: usize) -> *mut c_void;
    #[link_name = "_rjem_mallocx"]
    fn je_mallocx(size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_rallocx"]
    fn je_rallocx(ptr: *mut c_void, size: usize, flags: c_int) -> *mut c_void;
    #[link_name = "_rjem_realloc"]
    fn je_realloc(ptr: *mut c_void, size: usize) -> *mut c_void;
    #[link_name = "_rjem_sdallocx"]
    fn je_sdallocx(ptr: *mut c_void, size: usize, flags: c_int);
}

#[inline]
fn layout_to_flags(align: usize, size: usize) -> c_int {
    if align <= ALIGNOF_MAX_ALIGN_T && align <= size {
        0
    } else {
        align.trailing_zeros() as c_int
    }
}

macro_rules! assume {
    ($e:expr) => {
        if !($e) {
            core::hint::unreachable_unchecked();
        }
    };
}

struct Jemalloc;

unsafe impl GlobalAlloc for Jemalloc {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            je_malloc(layout.size())
        } else {
            je_mallocx(layout.size(), flags)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        let ptr = if flags == 0 {
            je_calloc(1, layout.size())
        } else {
            je_mallocx(layout.size(), flags | MALLOCX_ZERO)
        };
        ptr as *mut u8
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        assume!(!ptr.is_null());
        assume!(layout.size() != 0);
        let flags = layout_to_flags(layout.align(), layout.size());
        je_sdallocx(ptr as *mut c_void, layout.size(), flags)
    }

    #[inline]
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        assume!(layout.size() != 0);
        assume!(new_size != 0);
        let flags = layout_to_flags(layout.align(), new_size);
        let ptr = if flags == 0 {
            je_realloc(ptr as *mut c_void, new_size)
        } else {
            je_rallocx(ptr as *mut c_void, new_size, flags)
        };
        ptr as *mut u8
    }
}

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;


use std::collections::{BTreeMap, VecDeque};
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Sig72 {
    pub limbs: [u64; 8],
    pub v: u8,
}
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TimeoutPayload {
    pub ctx_pair: [u64; 2],
    pub tc_round: u64,
    pub row_round: u64,
    pub addr: [u8; 20],
}
pub struct Block([u8; 8]);
pub struct SignedStatus([u8; 8]);
pub struct PeerBody([u8; 8]);
pub enum SigningPayload<'a> {
    Block(&'a Block),
    Vote(&'a u8),
    Timeout(Box<TimeoutPayload>),
    Status(&'a SignedStatus),
    Peer(&'a PeerBody),
}
#[repr(u8)]
pub enum ConsensusError {
    E0 = 0,
    InvalidSig = 1,
    InvalidTcSig = 9,
    Wide([u64; 8]) = 10,
    Last = 45,
}
#[repr(C)]
pub struct Tc {
    pub _p: [u8; 0x88],
    pub round: u64,
}
#[repr(C)]
pub struct TcEntry {
    pub round: u64,
    pub sig: Sig72,
}
extern "Rust" {
    fn verify_consensus_sig(payload: &SigningPayload<'_>, signer: &[u8; 20], sig: &Sig72, stakes: &L1Map<[u8; 20], u64>) -> bool;
}
impl TimeoutPayload {
    #[inline]
    fn new(ctx_pair: &[u64; 2], tc: &Tc, row_round: u64, addr: &[u8; 20]) -> Self {
        Self { ctx_pair: *ctx_pair, tc_round: tc.round, row_round, addr: *addr }
    }
}
#[no_mangle]
pub fn check_tc(ctx_pair: &[u64; 2], tc: &Tc, stakes: &L1Map<[u8; 20], u64>, rows: &L1Map<[u8; 20], TcEntry>) -> Result<(), ConsensusError> {
    let mut f = |(signer, row): (&[u8; 20], &TcEntry)| {
        let TcEntry { round, sig } = row;
        let round = *round;
        let body = TimeoutPayload::new(ctx_pair, tc, round, signer);
        let payload = SigningPayload::Timeout(Box::new(body));
        if unsafe { verify_consensus_sig(&payload, signer, sig, stakes) } { Ok(()) } else { Err(ConsensusError::InvalidTcSig) }
    };
    match rows {
        L1Map::Small(v) => v.iter().map(|(k, x)| (k, x)).try_for_each(&mut f),
        L1Map::Large(b) => b.iter().try_for_each(&mut f),
    }
}

fn main() {
    let p: &(([u64; 2], Tc, L1Map<[u8; 20], u64>, L1Map<[u8; 20], TcEntry>)) = unsafe { &*std::hint::black_box(std::ptr::null()) };
    let r = check_tc(&p.0, &p.1, &p.2, &p.3);
    std::hint::black_box(&r);
}
