// Object-only ABI probe. All external functions are unresolved contracts.
// Mode ordinals from src/node115-db. Store contracts adapted from RE-009-i3923-abci-lthash-stores.
#![allow(dead_code)]
include!("allocator.rs");
use std::collections::{btree_map::Entry, BTreeMap};
use std::io;
#[repr(u64)]
pub enum Progress {
    Empty,
    Fixed(u64),
    Counting(u64),
}
#[derive(Clone, Copy)]
#[repr(u8)]
pub enum Mode {
    Candle,
    FundingLedgerUpdates,
    NonFundingLedgerUpdates,
    BoleInterest,
    PortfolioSamples,
    UserFills,
    AssetTrades,
    LegacyRewardHistory,
    ExplorerUserTxs,
    FundingHistory,
    AssetCtxHistory,
    OrderHistory,
    UserTwapSliceFills,
    TwapHistory,
    UserPositionSamples,
    UserAggregatedFills,
    SpotEvents,
    GovProposals,
    DelegatorEvents,
    DelegatorRewardHistory,
    ValidatorBucketStats,
    EvmTxs,
    EvmBlockNumbers,
    EvmBlocks,
    SettledOutcomes,
    SettledQuestions,
    EvmStateAccounts,
    EvmStateContracts,
    EvmStateStorage,
}

#[inline(always)]
const fn named(mode: Mode) -> bool {
    matches!(
        mode,
        EvmBlocks | EvmStateAccounts | EvmStateContracts | EvmStateStorage
    )
}

use Mode::*;
use Progress::*;
#[inline(always)]
const fn increment(state: Option<&Progress>, n: u64) -> u64 {
    if matches!(state, Some(Counting(_))) {
        0
    } else {
        n
    }
}
#[inline(always)]
pub const fn transition(mode: Mode, state: Option<&mut Progress>, increment: u64) -> bool {
    match mode {
        Candle
        | NonFundingLedgerUpdates
        | UserFills
        | AssetTrades
        | LegacyRewardHistory
        | ExplorerUserTxs
        | FundingHistory
        | AssetCtxHistory
        | OrderHistory
        | UserTwapSliceFills
        | TwapHistory
        | UserPositionSamples
        | UserAggregatedFills
        | SpotEvents
        | GovProposals
        | DelegatorEvents
        | DelegatorRewardHistory
        | ValidatorBucketStats => {
            if let Some(p) = state {
                match p {
                    Empty => *p = Counting(increment),
                    Fixed(_) => (),
                    Counting(n) => *n = updated_bytes(*n, increment),
                }
            }
        }
        EvmTxs | EvmBlockNumbers | EvmBlocks | SettledOutcomes | SettledQuestions
        | EvmStateAccounts | EvmStateContracts | EvmStateStorage => {
            if let Some(p) = state {
                match p {
                    Counting(n) => *n = updated_bytes(*n, increment),
                    Fixed(_) => (),
                    Empty => return false,
                }
            }
        }
        _ => {
            if let Some(p) = state {
                match p {
                    Counting(n) => *n = updated_bytes(*n, increment),
                    Fixed(_) => (),
                    Empty => *p = Fixed(increment),
                }
            }
        }
    }
    true
}
#[inline(always)]
const fn updated_bytes(previous: u64, length: u64) -> u64 {
    let (sum, overflow) = previous.overflowing_add(length);
    if overflow {
        previous.saturating_add(length)
    } else {
        sum
    }
}

const _: () = {
    let max = u64::MAX;
    assert!(updated_bytes(0, 0) == 0);
    assert!(updated_bytes(0, 1) == 1);
    assert!(updated_bytes(max - 2, 1) == max - 1);
    assert!(updated_bytes(max - 2, 2) == max);
    assert!(updated_bytes(max - 2, 3) == max);
    assert!(updated_bytes(max, 0) == max);
    assert!(updated_bytes(max, 1) == max);
};

#[repr(C)]
pub struct Table<K> {
    tracking: Tracking<K>,
    db: Db,
}
#[repr(C)]
struct Db {
    prefix: Vec<u8>,
    owner: &'static [usize; 9],
    mode: Mode,
    records: Option<Vec<u8>>,
}
#[repr(C)]
pub struct Row<'a, K> {
    k: K,
    value: Option<&'a u8>,
}
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Slot([u8; 20], Number);

trait Encode {
    fn encode(&self) -> Vec<u8>;
}
impl<const N: usize> Encode for [u8; N] {
    fn encode(&self) -> Vec<u8> {
        self.to_vec()
    }
}
impl Encode for Slot {
    fn encode(&self) -> Vec<u8> {
        let mut raw = [0u8; 52];
        raw[..20].copy_from_slice(&self.0);
        for (chunk, limb) in raw[20..].chunks_exact_mut(8).zip(self.1 .0.iter().rev()) {
            chunk.copy_from_slice(&limb.to_be_bytes());
        }
        raw.to_vec()
    }
}
struct Batch(*mut u8);
impl Drop for Batch {
    fn drop(&mut self) {
        unsafe { rocksdb_writebatch_destroy(self.0) }
    }
}
extern "C" {
    fn rocksdb_writebatch_create() -> *mut u8;
    fn rocksdb_writebatch_destroy(batch: *mut u8);
    fn rocksdb_writebatch_put(batch: *mut u8, k: *const u8, n: usize, v: *const u8, m: usize);
}
extern "Rust" {
    fn ext_write(db: usize, batch: Batch) -> Option<Vec<u8>>;
    fn prepare() -> [usize; 3];
    fn ext_stamp(selector: u32) -> std::time::Instant;
}
#[repr(C)]
struct Serializer<'a> {
    output: &'a mut Vec<u8>,
    depth: u16,
    human: bool,
    named: bool,
    bytes: u8,
}
enum Error {
    Io(u8, io::Error),
    A,
    B,
    C,
    Text(String),
}
macro_rules! store {
    ($name:ident,$k:ty,$state:ident,$record:ident,$ser:ident) => {
        /// # Safety
        /// Requires compatible allocator, batch ownership and helper contracts.
        /// This probe is never linked or called.
        #[no_mangle]
        pub unsafe fn $name(t: &mut Table<$k>, row: Row<'_, $k>) {
            extern "Rust" {
                fn $state<'a>(
                    e: Entry<'a, $k, Progress>,
                    db: &Db,
                    key: &$k,
                ) -> Option<&'a mut Progress>;
                fn $record(records: &mut Vec<u8>, aux: [usize; 3], data: Row<'_, $k>);
                fn $ser(value: &u8, s: &mut Serializer) -> Result<(), Error>;
            }
            #[inline(always)]
            unsafe fn encoded(value: &u8, named: bool) -> Result<Vec<u8>, Error> {
                let mut output = Vec::new();
                let mut s = Serializer {
                    output: &mut output,
                    depth: 1024,
                    human: false,
                    named,
                    bytes: 0,
                };
                $ser(value, &mut s).map(|_| output)
            }
            let _now = ext_stamp(1);
            let batch = Batch(rocksdb_writebatch_create());
            if let Some(value) = row.value {
                let key = row.k;
                let state = match &mut t.tracking {
                    Tracking::Enabled(m) => $state(m.entry(key), &t.db, &key),
                    _ => None,
                };
                let refs = vec![value];
                let inc = increment(state.as_deref(), refs.len() as u64);
                let prefixed = [t.db.prefix.clone(), row.k.encode()].concat();
                let full = [prefixed, Vec::new()].concat();
                if let Some(records) = t.db.records.as_mut() {
                    $record(
                        records,
                        prepare(),
                        Row {
                            k: row.k,
                            value: Some(value),
                        },
                    );
                }
                let data = match named(t.db.mode) {
                    true => encoded(value, true),
                    _ => encoded(value, false),
                }
                .ok()
                .unwrap_or_default();
                rocksdb_writebatch_put(
                    batch.0,
                    full.as_ptr(),
                    full.len(),
                    data.as_ptr(),
                    data.len(),
                );
                drop(data);
                drop(full);
                drop(refs);
                if !transition(t.db.mode, state, inc) {
                    return;
                }
            }
            if let Some(error) = ext_write(t.db.owner[8], batch) {
                drop(error)
            }
        }
    };
}
store!(account, [u8; 20], acct_state, acct_record, acct_ser);
store!(code, [u8; 32], code_state, code_record, code_ser);
store!(slot, Slot, slot_state, slot_record, slot_ser);
#[repr(u32)]
enum Tracking<K> {
    Disabled,
    Enabled(BTreeMap<K, Progress>),
}
const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<Progress>() == 16);
    assert!(offset_of!(Table<Slot>, db) == 32);
    assert!(offset_of!(Db, owner) == 24);
    assert!(offset_of!(Db, mode) == 32);
    assert!(offset_of!(Db, records) == 40);
    assert!(offset_of!(Serializer, named) == 11);
    assert!(offset_of!(Row<Slot>, value) == 56);
    assert!(offset_of!(Slot, 0) == 32);
    assert!(offset_of!(Row<[u8; 20]>, value) == 24);
    assert!(offset_of!(Row<[u8; 32]>, value) == 32);
};
#[derive(Clone, Copy, Eq, PartialEq)]
struct Number([u64; 4]);
impl Ord for Number {
    #[inline(always)]
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        let mut borrow = 0;
        let mut difference = 0;
        for (a, b) in self.0.into_iter().zip(other.0) {
            let mut d = 0;
            let c = core::arch::x86_64::_subborrow_u64(borrow, a, b, &mut d);
            difference |= d;
            borrow = c;
        }
        if difference == 0 {
            Equal
        } else if borrow != 0 {
            Less
        } else {
            Greater
        }
    }
}
impl PartialOrd for Number {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}
