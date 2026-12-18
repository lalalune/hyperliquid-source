#![allow(dead_code)]
// Static ABI probe. Reuse the previous packet's allocator for error destruction.
include!("allocator.rs");

use alloy_primitives::U256;
use builders::CompactAccount as Account;
use std::sync::Arc;

#[repr(C)]
pub struct Table<K> {
    tracking: Tracking<K>,
    db: Db,
    lanes: [u8; 2048],
    count: u64,
    bytes: u64,
}
const _: () = {
    use std::mem::offset_of;
    assert!(offset_of!(Table<Address>, db) == 32);
    assert!(offset_of!(Table<Hash>, db) == 32);
    assert!(offset_of!(Table<Key>, db) == 32);
    assert!(offset_of!(Table<Key>, lanes) == 248);
    assert!(offset_of!(Table<Key>, count) == 2296);
    assert!(offset_of!(Table<Key>, bytes) == 2304);
};
use rows18::SlotKey as Key;
type Slot = U256;
type Address = [u8; 20];

// Model the observed indirect cleanup, without claiming an error library.
struct Report(std::ptr::NonNull<Header>);
struct Header(&'static unsafe fn(*mut Header));
impl Drop for Report {
    fn drop(&mut self) {
        unsafe { (*self.0.as_ref().0)(self.0.as_ptr()) }
    }
}
#[repr(u64)]
enum Error {
    Plain0,
    Plain1,
    Dynamic(Report),
    Owned3(String),
    Owned4(Vec<u8>),
}
type Read<T> = Result<Option<T>, Error>;
impl<K> Table<K> {
    #[inline(always)]
    fn mix<const ADD: bool>(&mut self, v: Vec<u8>) {
        if ADD {
            self.count = self.count.saturating_add(1);
            self.bytes = updated_bytes(self.bytes, v.len() as u64);
        } else {
            self.count = self.count.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(v.len() as u64);
        }
        let output = expand(v);
        for (a, b) in self
            .lanes
            .as_chunks_mut::<2>()
            .0
            .iter_mut()
            .zip(output.as_chunks::<2>().0)
        {
            let x = u16::from_be_bytes([a[0], a[1]]);
            let y = u16::from_be_bytes([b[0], b[1]]);
            let v = if ADD {
                x.wrapping_add(y)
            } else {
                x.wrapping_sub(y)
            };
            a.copy_from_slice(&v.to_be_bytes());
        }
    }
}
#[no_mangle]
pub unsafe fn update(t: &mut Table<Key>, k: &Key, v: &Slot) {
    match slot_read(&t.db, *k) {
        Err(e) => drop(e),
        Ok(None) => {}
        Ok(Some(ref old)) => {
            if old == v {
                return;
            }
            t.mix::<false>(slot_entry(k, old));
        }
    }
    let next = slot_entry(k, v);
    t.mix::<true>(next);
    builders::slot(
        t,
        Row {
            k: *k,
            value: Some(v),
        },
    );
}

#[inline(never)]
unsafe fn slot_entry(k: &Key, v: &Slot) -> Vec<u8> {
    let mut bytes = [0; 52];
    // Address occupies 20 bytes at +32 in the 56-byte key.
    bytes[..20].copy_from_slice(k.address.as_slice());
    for (chunk, limb) in bytes[20..]
        .chunks_exact_mut(8)
        .zip(k.slot.as_limbs().iter().rev())
    {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    [bytes.to_vec(), slot_value(v)].concat()
}

#[inline(never)]
fn slot_value(v: &Slot) -> Vec<u8> {
    let mut bytes = v.as_limbs().as_bytes().to_vec();
    bytes.reverse();
    bytes
}

trait NativeBytes {
    fn as_bytes(&self) -> &[u8];
}
impl NativeBytes for [u64] {
    fn as_bytes(&self) -> &[u8] {
        // u64 has no padding, and the returned slice borrows the same storage.
        unsafe { std::slice::from_raw_parts(self.as_ptr().cast(), std::mem::size_of_val(self)) }
    }
}

fn main() {
    std::hint::black_box([
        update as *const (),
        get as *const (),
        write as *const (),
        copy_prefix as *const (),
        reserve_slots as *const (),
        change as *const (),
        change_code as *const (),
        slot_key as *const (),
        acct_key as *const (),
        code_key as *const (),
        slot_read as *const (),
        account_read as *const (),
        code_read as *const (),
        slot_entry as *const (),
        account_entry as *const (),
        code_entry as *const (),
    ]);
}
#[inline(never)]
unsafe fn account_entry(k: &Address, v: &Account) -> Vec<u8> {
    let address = k.to_vec();
    let mut bytes = [0; 72];
    for (chunk, limb) in bytes[..32]
        .chunks_exact_mut(8)
        .zip(v.b.as_limbs().iter().rev())
    {
        chunk.copy_from_slice(&limb.to_be_bytes());
    }
    bytes[32..40].copy_from_slice(&v.n.to_be_bytes());
    bytes[40..].copy_from_slice(v.c.as_slice());
    [address, bytes.to_vec()].concat()
}
#[inline(never)]

fn expand(encoded: Vec<u8>) -> [u8; 2048] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&encoded);
    let mut output = [0; 2048];
    hasher.finalize_xof().fill(&mut output);
    output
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
#[no_mangle]
pub unsafe fn change(t: &mut Table<Address>, k: &Address, v: &Account) {
    match account_read(&t.db, *k) {
        Err(e) => drop(e),
        Ok(None) => {}
        Ok(Some(ref old)) => {
            let a = *old;
            if a.n == v.n && a.b == v.b && a.c == v.c {
                return;
            }
            t.mix::<false>(account_entry(k, old));
        }
    }
    let next = account_entry(k, v);
    t.mix::<true>(next);
    builders::account(
        t,
        Row {
            k: *k,
            value: Some(v),
        },
    );
}
use revm_bytecode::Bytecode as Code;
type Hash = [u8; 32];
#[inline(never)]
fn code_entry(k: &Hash, v: &Code) -> Vec<u8> {
    [k.to_vec(), v.original_byte_slice().to_vec()].concat()
}
#[no_mangle]
pub unsafe fn change_code(t: &mut Table<Hash>, k: &Hash, v: &Code) {
    match code_read(&t.db, *k) {
        Err(e) => drop(e),
        Ok(None) => {}
        Ok(Some(old)) => {
            if old.original_byte_slice() == v.original_byte_slice() {
                return;
            }
            t.mix::<false>(code_entry(k, &old));
        }
    }
    let next = code_entry(k, v);
    t.mix::<true>(next);
    builders::code(
        t,
        Row {
            k: *k,
            value: Some(v),
        },
    );
}
mod builders {
    use super::*;
    pub(super) fn get(
        db: &rocksdb::DB,
        k: Vec<u8>,
    ) -> Result<Option<rocksdb::DBPinnableSlice<'_>>, rocksdb::Error> {
        db.get_pinned(k)
    }

    pub(super) fn write(db: &rocksdb::DB, batch: rocksdb::WriteBatch) -> bool {
        db.write(batch).is_ok()
    }
    pub(super) trait EncodedKey {
        fn to_bytes(&self) -> Vec<u8>;
    }
    impl EncodedKey for Hash {
        fn to_bytes(&self) -> Vec<u8> {
            self.to_vec()
        }
    }
    impl EncodedKey for Address {
        fn to_bytes(&self) -> Vec<u8> {
            self.to_vec()
        }
    }
    impl EncodedKey for Key {
        fn to_bytes(&self) -> Vec<u8> {
            let mut out = [0; 52];
            out[..20].copy_from_slice(self.address.as_slice());
            for (chunk, limb) in out[20..]
                .chunks_exact_mut(8)
                .zip(self.slot.as_limbs().iter().rev())
            {
                chunk.copy_from_slice(&limb.to_be_bytes());
            }
            out.to_vec()
        }
    }
    macro_rules! table {
        ($key:ty,$value:ty,$read:ident,$keyfn:ident,$decode:ident,$extdec:ident) => {
            unsafe extern "Rust" {
                fn $extdec(data: &[u8]) -> Result<$value, Error>;
            }
            #[inline(never)]
            unsafe fn $decode(data: &[u8]) -> Result<$value, Error> {
                $extdec(data)
            }
            #[inline(never)]
            pub(super) unsafe fn $read(db: &Db, key: $key) -> Read<$value> {
                let database = &db.owner;
                #[inline]
                unsafe fn full_key(db: &Db, key: &$key) -> Vec<u8> {
                    [$keyfn(db, key), Vec::new()].concat()
                }
                let value = database
                    .get_pinned(full_key(db, &key))
                    .map_err(|e| Error::Owned3(e.into_string()))?;
                if let Some(v) = value {
                    $decode(v.as_ref()).map(Some)
                } else {
                    Ok(None)
                }
            }
        };
    }
    table!(Key, Slot, slot_read, slot_key, slot_decode, ext_sd);
    table!(
        Address,
        Account,
        account_read,
        acct_key,
        acct_decode,
        ext_ad
    );
    table!(Hash, Code, code_read, code_key, code_decode, ext_cd);

    macro_rules! mk {
        ($keyfn:ident,$key:ty) => {
            #[inline(never)]
            pub(super) unsafe fn $keyfn(db: &Db, key: &$key) -> Vec<u8> {
                let prefix = &db.prefix;
                [super::copy_prefix(prefix), key.to_bytes()].concat()
            }
        };
    }
    mk!(slot_key, Key);
    mk!(acct_key, Address);
    mk!(code_key, Hash);

    use std::collections::{btree_map::Entry, BTreeMap};

    #[repr(u64)]
    pub enum Progress {
        Empty,
        Fixed(u64),
        Counting(u64),
    }
    type Mode = u8;

    #[inline(always)]
    const fn named(mode: Mode) -> bool {
        matches!(mode & 31, 23 | 26..=28)
    }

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
        match mode & 31 {
            0 | 2 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20 => {
                match state {
                    Some(s @ Empty) => *s = Counting(increment),
                    Some(Counting(n)) => *n = updated_bytes(*n, increment),
                    _ => (),
                }
            }
            21 | 22 | 23 | 24 | 25 | 26 | 27 | 28 => match state {
                Some(Empty) => return false,
                Some(Counting(n)) => *n = updated_bytes(*n, increment),
                _ => (),
            },
            _ => match state {
                Some(s @ Empty) => *s = Fixed(increment),
                Some(Counting(n)) => *n = updated_bytes(*n, increment),
                _ => (),
            },
        }
        true
    }

    #[repr(C)]
    pub(super) struct Db {
        pub(super) prefix: Vec<u8>,
        pub(super) owner: Arc<rocksdb::DB>,
        mode: Mode,
        records: Option<Vec<u8>>,
        unknown: [u64; 19],
    }
    #[repr(C)]
    pub struct Row<'a, K, V> {
        pub(super) k: K,
        pub(super) value: Option<&'a V>,
    }

    extern "Rust" {
        fn prepare() -> [usize; 3];
    }
    use alloy_primitives::{b256, B256, U256};
    use serde::Serialize;

    fn empty_hash(h: &B256) -> bool {
        *h == b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
    }

    fn is_default<T: Default + PartialEq>(value: &T) -> bool {
        value == &T::default()
    }

    #[derive(Serialize, Clone, Copy)]
    pub struct CompactAccount {
        #[serde(skip_serializing_if = "is_default")]
        pub(super) b: U256,
        #[serde(skip_serializing_if = "is_default")]
        pub(super) n: u64,
        #[serde(skip_serializing_if = "empty_hash")]
        pub(super) c: B256,
    }

    const _: () = {
        assert!(std::mem::size_of::<CompactAccount>() == 72);
        assert!(std::mem::offset_of!(CompactAccount, b) == 0);
        assert!(std::mem::offset_of!(CompactAccount, c) == 32);
        assert!(std::mem::offset_of!(CompactAccount, n) == 64);
    };

    macro_rules! store {
        ($name:ident,$k:ty,$v:ty,$state:ident,$record:ident) => {
            /// # Safety
            /// Requires compatible allocator, batch ownership and helper contracts.
            /// This probe is linked for static comparison only.
            #[inline(never)]
            pub(super) unsafe fn $name(t: &mut Table<$k>, row: Row<'_, $k, $v>) {
                extern "Rust" {
                    fn $state<'a>(
                        e: Entry<'a, $k, Progress>,
                        db: &Db,
                        key: &$k,
                    ) -> Option<&'a mut Progress>;
                    fn $record(records: &mut Vec<u8>, aux: [usize; 3], data: Row<'_, $k, $v>);
                }
                let _now = std::time::Instant::now();
                let mut batch = rocksdb::WriteBatch::default();
                if let Some(value) = row.value {
                    let key = row.k;
                    let state = match &mut t.tracking {
                        Tracking::Enabled(m) => $state(m.entry(key), &t.db, &key),
                        _ => None,
                    };
                    let refs = vec![value];
                    let inc = increment(state.as_deref(), refs.len() as u64);
                    let prefixed = [super::copy_prefix(&t.db.prefix), row.k.to_bytes()].concat();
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
                    let data = if named(t.db.mode) {
                        rmp_serde::to_vec_named(value)
                    } else {
                        rmp_serde::to_vec(value)
                    }
                    .unwrap_or_default();
                    batch.put(full, data);
                    drop(refs);
                    if !transition(t.db.mode, state, inc) {
                        return;
                    }
                }
                if let Err(e) = t.db.owner.write(batch) {
                    drop(e.into_string());
                }
            }
        };
    }
    #[repr(u32)]
    pub(super) enum Tracking<K> {
        Disabled,
        Enabled(BTreeMap<K, Progress>),
    }
    store!(account, [u8; 20], CompactAccount, acct_state, acct_record);
    store!(slot, Key, U256, slot_state, slot_record);
    store!(code, [u8; 32], super::Code, code_state, code_record);
}

use builders::*;
fn reserve_slots(v: &mut Vec<Slot>, n: usize) {
    v.reserve(n)
}

fn copy_prefix(p: &Vec<u8>) -> Vec<u8> {
    p.to_vec()
}
