#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::sync::atomic::AtomicUsize;

// ============================================================================
// 1. Clean-room const fn Keccak-256 (Ethereum event topic hash:
//    keccak256("RawAction(address,bytes)") -> 0x458200 / 0x456520 / 0x453180)
// ============================================================================

const KECCAK_RC: [u64; 24] = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
];

const KECCAK_RHO: [[u32; 5]; 5] = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
];

const fn keccak256_short(msg: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 136];
    let mut i = 0;
    while i < msg.len() {
        block[i] = msg[i];
        i += 1;
    }
    block[msg.len()] = 0x01;
    block[135] |= 0x80;

    let mut st = [0u64; 25];
    let mut j = 0;
    while j < 17 {
        st[j] = u64::from_le_bytes([
            block[j * 8],
            block[j * 8 + 1],
            block[j * 8 + 2],
            block[j * 8 + 3],
            block[j * 8 + 4],
            block[j * 8 + 5],
            block[j * 8 + 6],
            block[j * 8 + 7],
        ]);
        j += 1;
    }

    let mut r = 0;
    while r < 24 {
        let mut c = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
            x += 1;
        }
        let mut d = [0u64; 5];
        let mut x = 0;
        while x < 5 {
            d[x] = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            x += 1;
        }
        let mut k = 0;
        while k < 25 {
            st[k] ^= d[k % 5];
            k += 1;
        }
        let mut b = [0u64; 25];
        let mut x = 0;
        while x < 5 {
            let mut y = 0;
            while y < 5 {
                b[y + 5 * ((2 * x + 3 * y) % 5)] = st[x + 5 * y].rotate_left(KECCAK_RHO[x][y]);
                y += 1;
            }
            x += 1;
        }
        let mut x = 0;
        while x < 5 {
            let mut y = 0;
            while y < 5 {
                st[x + 5 * y] = b[x + 5 * y] ^ ((!b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]);
                y += 1;
            }
            x += 1;
        }
        st[0] ^= KECCAK_RC[r];
        r += 1;
    }

    let mut out = [0u8; 32];
    let mut w = 0;
    while w < 4 {
        let bs = st[w].to_le_bytes();
        let mut t = 0;
        while t < 8 {
            out[w * 8 + t] = bs[t];
            t += 1;
        }
        w += 1;
    }
    out
}

const fn slice16(src: [u8; 32], start: usize) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = src[start + i];
        i += 1;
    }
    out
}

pub static RAW_ACTION_TOPIC_32: [u8; 32] = keccak256_short(b"RawAction(address,bytes)");
pub static RAW_ACTION_TOPIC_LO16: [u8; 16] = slice16(RAW_ACTION_TOPIC_32, 0);
pub static RAW_ACTION_TOPIC_HI16: [u8; 16] = slice16(RAW_ACTION_TOPIC_32, 16);

// ============================================================================
// 2. EVM SIMD / numeric / system-address constants
// ============================================================================

const fn reverse_pad16(s: &[u8]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut i = 0;
    while i < s.len() {
        out[15 - i] = s[i];
        i += 1;
    }
    out
}

pub static WRAPPED_HYPE_REV16: [u8; 16] = reverse_pad16(b"Wrapped HYPE");
pub static WHYPE_REV16: [u8; 16] = reverse_pad16(b"WHYPE");
pub static SYS_ADDR_3333_HEAD16: [u8; 16] = [
    b'3', b'3', b'3', b'3', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
pub static SYS_ADDR_5555_HEAD16: [u8; 16] = [
    b'U', b'U', b'U', b'U', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];
pub static U32_24: u32 = 24;
pub static USIZE_FIVE_OFFSETS: [usize; 5] = [112, 104, 120, 136, 120];
pub static U32_SIX_ENUMS: [u32; 6] = [0, 1, 0, 3, 0, 4];
// EVM precompile address 0x0000000000000000000000000000000000000814
pub static PRECOMPILE_ADDR_0814: [u8; 20] = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x08, 0x14,
];
// EVM system contract addresses 0x2222..., 0x3333..., 0x5555...
pub static SYS_ADDR_2222: [u8; 20] = [0x22; 20];
pub static SYS_ADDR_3333: [u8; 20] = [0x33; 20];
pub static SYS_ADDR_5555: [u8; 20] = [0x55; 20];

// ============================================================================
// 3. String literals
// ============================================================================

pub static RODATA_STRINGS: &[&str] = &[
    "TransactionSignedWire",
    "Uint conversion error",
    "no current suffix offset",
    "topic list length mismatch",
    "RawAction(address,bytes)",
    "transaction id overflow",
    "utils::abi_decode",
];

// ============================================================================
// 4. LLVM relative switch jump tables (4 distinct arm-equivalence patterns)
// ============================================================================

#[inline(never)]
fn arm_op(acc: &mut u64, k: u64) {
    *acc = acc.wrapping_mul(6364136223846793005).wrapping_add(k);
}

#[inline(never)]
pub fn jt_4_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1); arm_op(acc, 10); }
        1 => { arm_op(acc, 20); f(acc, 2); }
        2 => { f(acc, 3); f(acc, 30); arm_op(acc, 300); }
        3 => { arm_op(acc, 40); arm_op(acc, 400); f(acc, 4); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_5_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 11); arm_op(acc, 101); }
        1 => { arm_op(acc, 202); f(acc, 22); }
        2 => { f(acc, 33); f(acc, 34); arm_op(acc, 303); }
        3 => { arm_op(acc, 404); arm_op(acc, 405); f(acc, 44); }
        4 => { f(acc, 55); arm_op(acc, 505); f(acc, 56); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_5_shared_2_4(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 11); arm_op(acc, 101); }
        1 => { arm_op(acc, 202); f(acc, 22); }
        2 | 4 => { f(acc, 33); f(acc, 34); arm_op(acc, 303); }
        3 => { arm_op(acc, 404); arm_op(acc, 405); f(acc, 44); }
        _ => {}
    }
}

#[inline(never)]
pub fn jt_17_distinct(tag: u8, acc: &mut u64, f: fn(&mut u64, u64)) {
    match tag {
        0 => { f(acc, 1001); arm_op(acc, 1003); f(acc, 1002); }
        1 => { arm_op(acc, 1008); f(acc, 1010); arm_op(acc, 1011); }
        2 => { f(acc, 1015); f(acc, 1017); arm_op(acc, 1017); }
        3 => { f(acc, 1022); arm_op(acc, 1024); f(acc, 1023); }
        4 => { arm_op(acc, 1029); f(acc, 1031); arm_op(acc, 1032); }
        5 => { f(acc, 1036); f(acc, 1038); arm_op(acc, 1038); }
        6 => { f(acc, 1043); arm_op(acc, 1045); f(acc, 1044); }
        7 => { arm_op(acc, 1050); f(acc, 1052); arm_op(acc, 1053); }
        8 => { f(acc, 1057); f(acc, 1059); arm_op(acc, 1059); }
        9 => { f(acc, 1064); arm_op(acc, 1066); f(acc, 1065); }
        10 => { arm_op(acc, 1071); f(acc, 1073); arm_op(acc, 1074); }
        11 => { f(acc, 1078); f(acc, 1080); arm_op(acc, 1080); }
        12 => { f(acc, 1085); arm_op(acc, 1087); f(acc, 1086); }
        13 => { arm_op(acc, 1092); f(acc, 1094); arm_op(acc, 1095); }
        14 => { f(acc, 1099); f(acc, 1101); arm_op(acc, 1101); }
        15 => { f(acc, 1106); arm_op(acc, 1108); f(acc, 1107); }
        16 => { arm_op(acc, 1113); f(acc, 1115); arm_op(acc, 1116); }
        _ => {}
    }
}

// ============================================================================
// 5. .data.rel.ro registrable objects
// ============================================================================

// 5a. [&'static str; 2] = ["signature", "transaction"] (32 B: 0x642d2f0, 0x648d9b8)
pub static SIG_TX_FIELDS: [&'static str; 2] = ["signature", "transaction"];

// 5b. Empty hashbrown RawTable (32 B: 0x64a9948 covering 0x64a9948 & 0x64a9958)
static EMPTY_CTRL_GROUP: [u8; 16] = [0xff; 16];

#[repr(C)]
pub struct EmptyRawTableShape {
    pub ctrl: &'static [u8; 16],
    pub bucket_mask: usize,
    pub growth_left: usize,
    pub items: usize,
}

pub static EMPTY_RAW_TABLE: EmptyRawTableShape = EmptyRawTableShape {
    ctrl: &EMPTY_CTRL_GROUP,
    bucket_mask: 0,
    growth_left: 0,
    items: 0,
};

// 5c. 32-byte dyn Trait 1-method vtable (drop=None, size=24, align=8: 0x6443e18)
pub trait OneMethodCopy {
    fn invoke(&self) -> usize;
}

#[derive(Copy, Clone)]
pub struct CopyS24A8(pub [u64; 3]);
impl OneMethodCopy for CopyS24A8 {
    #[inline(never)]
    fn invoke(&self) -> usize {
        self.0[0] as usize
    }
}

const _: () = assert!(
    core::mem::size_of::<CopyS24A8>() == 24 && core::mem::align_of::<CopyS24A8>() == 8
);

#[inline(never)]
pub fn unsize_one_copy_s24(x: &CopyS24A8) -> &dyn OneMethodCopy {
    x
}

// ============================================================================
// 6. Rule-4 pointer-only .data.rel.ro shape (7 x 40 B bytes::Bytes custom vtables)
// ============================================================================

#[repr(C)]
pub struct BytesVtableShape {
    pub clone_fn: fn(usize) -> usize,
    pub to_vec_fn: fn(usize) -> usize,
    pub to_mut_fn: fn(usize) -> usize,
    pub is_unique_fn: fn(usize) -> bool,
    pub drop_fn: fn(usize),
}

#[inline(never)] fn bv_clone(x: usize) -> usize { x.wrapping_add(1) }
#[inline(never)] fn bv_to_vec(x: usize) -> usize { x.wrapping_add(2) }
#[inline(never)] fn bv_to_mut(x: usize) -> usize { x.wrapping_add(3) }
#[inline(never)] fn bv_is_unique(x: usize) -> bool { x == 1 }
#[inline(never)] fn bv_drop(x: usize) { let _ = x; }

pub static BYTES_VTABLE_SHAPE: BytesVtableShape = BytesVtableShape {
    clone_fn: bv_clone,
    to_vec_fn: bv_to_vec,
    to_mut_fn: bv_to_mut,
    is_unique_fn: bv_is_unique,
    drop_fn: bv_drop,
};

// ============================================================================
// 7. .data registrable objects (3 x 32 B static Bytes slots: 0x64fd8f8, 0x64fd918, 0x64fd938)
//    AtomicUsize places these safely into writable .data under #![forbid(unsafe_code)].
// ============================================================================

#[repr(C)]
pub struct StaticBytesDataSlot {
    pub vtable: &'static BytesVtableShape,
    pub ptr: &'static u8,
    pub len: AtomicUsize,
    pub extra: AtomicUsize,
}

static DUMMY_BYTECODE_ANCHOR: u8 = 0x60;

pub static BYTES_SLOT_544: StaticBytesDataSlot = StaticBytesDataSlot {
    vtable: &BYTES_VTABLE_SHAPE,
    ptr: &DUMMY_BYTECODE_ANCHOR,
    len: AtomicUsize::new(0x220),
    extra: AtomicUsize::new(0),
};

pub static BYTES_SLOT_122: StaticBytesDataSlot = StaticBytesDataSlot {
    vtable: &BYTES_VTABLE_SHAPE,
    ptr: &DUMMY_BYTECODE_ANCHOR,
    len: AtomicUsize::new(0x7a),
    extra: AtomicUsize::new(0),
};

pub static BYTES_SLOT_2041: StaticBytesDataSlot = StaticBytesDataSlot {
    vtable: &BYTES_VTABLE_SHAPE,
    ptr: &DUMMY_BYTECODE_ANCHOR,
    len: AtomicUsize::new(0x7f9),
    extra: AtomicUsize::new(0),
};

// Keep all statics/functions live in the compiled object.
#[inline(never)]
pub fn touch_all() -> usize {
    let mut acc = 0u64;
    acc = acc
        .wrapping_add(RAW_ACTION_TOPIC_32[0] as u64)
        .wrapping_add(RAW_ACTION_TOPIC_LO16[0] as u64)
        .wrapping_add(RAW_ACTION_TOPIC_HI16[0] as u64)
        .wrapping_add(WRAPPED_HYPE_REV16[15] as u64)
        .wrapping_add(WHYPE_REV16[15] as u64)
        .wrapping_add(SYS_ADDR_3333_HEAD16[0] as u64)
        .wrapping_add(SYS_ADDR_5555_HEAD16[0] as u64)
        .wrapping_add(U32_24 as u64)
        .wrapping_add(USIZE_FIVE_OFFSETS[0] as u64)
        .wrapping_add(U32_SIX_ENUMS[1] as u64)
        .wrapping_add(PRECOMPILE_ADDR_0814[19] as u64)
        .wrapping_add(SYS_ADDR_2222[0] as u64)
        .wrapping_add(SYS_ADDR_3333[0] as u64)
        .wrapping_add(SYS_ADDR_5555[0] as u64)
        .wrapping_add(RODATA_STRINGS.len() as u64)
        .wrapping_add(SIG_TX_FIELDS[0].len() as u64)
        .wrapping_add(EMPTY_RAW_TABLE.ctrl[0] as u64)
        .wrapping_add((BYTES_VTABLE_SHAPE.clone_fn)(1) as u64)
        .wrapping_add(BYTES_SLOT_544.len.load(core::sync::atomic::Ordering::Relaxed) as u64)
        .wrapping_add(BYTES_SLOT_122.len.load(core::sync::atomic::Ordering::Relaxed) as u64)
        .wrapping_add(BYTES_SLOT_2041.len.load(core::sync::atomic::Ordering::Relaxed) as u64);
    acc as usize
}
