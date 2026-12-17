use std::alloc::{GlobalAlloc, Layout};
use std::convert::Infallible;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use evm_identity_batch_8_ext::{
    calc_next_block_base_fee, empty_bytecode, make_empty_bytecode, BaseFeeParams, BytecodeInner,
    EMPTY_BYTECODE_2, FOLD_SECRET,
};

extern "C" {
    fn _rjem_malloc(size: usize) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}

struct JemallocShim;

unsafe impl GlobalAlloc for JemallocShim {
    #[inline]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        _rjem_malloc(layout.size())
    }

    #[inline]
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let flags = if layout.align() <= 8 && layout.align() <= layout.size() {
            0
        } else {
            layout.align().trailing_zeros() as i32
        };
        _rjem_sdallocx(ptr, layout.size(), flags);
    }
}

#[global_allocator]
static ALLOC: JemallocShim = JemallocShim;

static SINK: AtomicUsize = AtomicUsize::new(0);

const MIN_BASE_FEE: u64 = 100_000_000;
const KECCAK_EMPTY: [u8; 32] = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0,
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

#[repr(C)]
pub struct Header {
    pub gas_used: u64,
    pub _mid: [u8; 0x218],
    pub gas_limit: u64,
    pub base_fee: u64,
}

#[repr(u32)]
pub enum ParentEnum {
    Other = 0,
    Reth115(Header) = 1,
}

#[no_mangle]
#[inline(never)]
pub fn evm_next_base_fee_42131e0(parent: &ParentEnum) -> u64 {
    match parent {
        ParentEnum::Reth115(h) => {
            let used = h.gas_used;
            let limit = h.gas_limit;
            let bf = h.base_fee;
            calc_next_block_base_fee(
                bf,
                limit,
                used,
                BaseFeeParams {
                    max_change_denominator: 8,
                    elasticity_multiplier: 2,
                },
            )
            .max(MIN_BASE_FEE)
        }
        ParentEnum::Other => MIN_BASE_FEE,
    }
}

pub struct ThinErr(NonNull<*const unsafe fn(*mut u8)>);
impl Drop for ThinErr {
    #[inline(always)]
    fn drop(&mut self) {
        unsafe {
            let vtable = *self.0.as_ptr();
            (*vtable)(self.0.as_ptr() as *mut u8);
        }
    }
}

pub enum DbErr {
    E0(u64),
    E1(u64),
    E2(ThinErr),
    E3(String),
    E4(Vec<u8>),
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct RawAccount {
    pub balance: [u64; 4],
    pub code_hash: [u64; 4],
    pub nonce: u64,
}

#[repr(C)]
pub struct BasicAccountOut {
    pub balance: [u64; 4],
    pub code_hash: [u64; 4],
    pub nonce: u64,
    pub code: Option<Arc<BytecodeInner>>,
    pub flags: u32,
}

pub struct AccountsTable(pub u8);
impl AccountsTable {
    #[inline(never)]
    fn get(&self, addr: &[u8; 20]) -> Result<Option<RawAccount>, DbErr> {
        SINK.fetch_add(self as *const Self as usize ^ addr as *const _ as usize, Ordering::SeqCst);
        match std::hint::black_box(0u8) {
            0 => Ok(None),
            1 => Ok(Some(RawAccount { balance: [0; 4], code_hash: [0; 4], nonce: 0 })),
            2 => Err(DbErr::E0(0)),
            3 => Err(DbErr::E1(0)),
            4 => Err(DbErr::E2(ThinErr(NonNull::dangling()))),
            5 => Err(DbErr::E3(String::new())),
            _ => Err(DbErr::E4(Vec::new())),
        }
    }
}

pub struct ContractsTable(pub u8);
impl ContractsTable {
    #[inline(never)]
    fn get(&self, hash: &[u8; 32]) -> Result<Option<Arc<BytecodeInner>>, DbErr> {
        SINK.fetch_add(self as *const Self as usize ^ hash as *const _ as usize, Ordering::SeqCst);
        match std::hint::black_box(0u8) {
            0 => Ok(None),
            1 => Ok(Some(Arc::new(BytecodeInner { raw: [0; 0x70] }))),
            2 => Err(DbErr::E0(0)),
            3 => Err(DbErr::E1(0)),
            4 => Err(DbErr::E2(ThinErr(NonNull::dangling()))),
            5 => Err(DbErr::E3(String::new())),
            _ => Err(DbErr::E4(Vec::new())),
        }
    }
}

#[repr(C)]
pub struct EvmDb {
    pub _pad0: [u8; 0x20],
    pub accounts: AccountsTable,
    pub _pad1: [u8; 0x907],
    pub contracts: ContractsTable,
}

#[no_mangle]
#[inline(never)]
pub fn evm_code_by_hash_43c8ec0(db: &EvmDb, hash: &[u8; 32]) -> Arc<BytecodeInner> {
    let table = &db.contracts;
    let h = *hash;
    match table.get(&h) {
        Ok(v) => v,
        Err(e) => {
            drop(e);
            None
        }
    }
    .unwrap_or_else(empty_bytecode)
}

#[no_mangle]
#[inline(never)]
pub fn evm_basic_ref_43c8f80(db: &EvmDb, addr: &[u8; 20]) -> Result<Option<BasicAccountOut>, Infallible> {
    let table = &db.accounts;
    let a = *addr;
    let res = match table.get(&a) {
        Ok(v) => v,
        Err(e) => {
            drop(e);
            None
        }
    };
    Ok(res.map(|raw| BasicAccountOut {
        balance: raw.balance,
        code_hash: raw.code_hash,
        nonce: raw.nonce,
        code: None,
        flags: 0,
    }))
}

#[repr(C)]
pub struct AccountInfo {
    pub _head: [u8; 0x48],
    pub code_hash: [u8; 32],
    pub _mid: [u8; 8],
    pub code: Option<Arc<BytecodeInner>>,
}

#[no_mangle]
#[inline(never)]
pub fn evm_load_code_433c5d0(info: &mut AccountInfo, db: &&EvmDb) {
    if info.code.is_some() {
        return;
    }
    let code_hash = info.code_hash;
    let code = if code_hash == KECCAK_EMPTY {
        empty_bytecode()
    } else {
        let h = info.code_hash;
        match (*db).contracts.get(&h) {
            Ok(v) => v,
            Err(e) => {
                drop(e);
                None
            }
        }
        .unwrap_or_else(empty_bytecode)
    };
    info.code = Some(code);
}

#[no_mangle]
#[inline(never)]
pub fn keep_second_lock() -> Arc<BytecodeInner> {
    Arc::clone(EMPTY_BYTECODE_2.get_or_init(make_empty_bytecode))
}

#[repr(C)]
pub struct CacheAccount {
    pub _pad: [u8; 0x20],
    pub seed: u64,
}

#[repr(C)]
pub struct FoldHasher {
    pub sponge: u128,
    pub seeds: &'static [u64; 4],
    pub accumulator: u64,
    pub sponge_len: u8,
}

#[repr(C)]
pub struct SlotEntry {
    pub _pad: [u64; 4],
    pub val: [u64; 4],
}

#[inline(never)]
fn map_get_account(map: *const u8, addr: *const u8) -> Option<&'static CacheAccount> {
    SINK.fetch_add(map as usize ^ addr as usize, Ordering::SeqCst);
    std::hint::black_box(None)
}

#[inline(never)]
fn hash_u256(slot: &[u64; 4], h: &mut FoldHasher) {
    SINK.fetch_add(slot as *const _ as usize ^ h as *const _ as usize, Ordering::SeqCst);
    h.sponge = std::hint::black_box(1u128);
    h.accumulator = std::hint::black_box(3);
    h.sponge_len = std::hint::black_box(1);
}

#[inline(never)]
fn map_get_slot(acc: &CacheAccount, hash: u64, slot: &[u64; 4]) -> Option<SlotEntry> {
    SINK.fetch_add(
        acc as *const _ as usize ^ hash as usize ^ slot as *const _ as usize,
        Ordering::SeqCst,
    );
    std::hint::black_box(None)
}

#[inline(always)]
fn folded_multiply(x: u64, y: u64) -> u64 {
    let full = (x as u128).wrapping_mul(y as u128);
    (full as u64) ^ ((full >> 64) as u64)
}

#[inline(never)]
fn evm_cache_storage_5be3340(map: *const u8, addr: *const u8, slot: &[u64; 4]) -> Option<[u64; 4]> {
    let acc = map_get_account(map, addr)?;
    let hash = {
        let mut h = FoldHasher {
            sponge: 0,
            seeds: &FOLD_SECRET,
            accumulator: acc.seed,
            sponge_len: 0,
        };
        hash_u256(slot, &mut h);
        if h.sponge_len > 0 {
            let lo = h.sponge as u64;
            let hi = (h.sponge >> 64) as u64;
            folded_multiply(lo ^ h.accumulator, hi ^ h.seeds[0])
        } else {
            h.accumulator
        }
    };
    map_get_slot(acc, hash, slot).map(|e| e.val)
}

pub fn call_cache_storage_5be3340(map: *const u8, addr: *const u8, slot: &[u64; 4]) -> Option<[u64; 4]> {
    evm_cache_storage_5be3340(
        std::hint::black_box(map),
        std::hint::black_box(addr),
        std::hint::black_box(slot),
    )
}
