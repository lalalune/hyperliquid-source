//! Account records of the EVM journal, at the offsets that node #115 uses.
use std::collections::HashMap;
use std::hash::{BuildHasher, Hash, Hasher};
use std::mem::offset_of;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Address(pub [u8; 20]);

impl Hash for Address {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Word(pub [u64; 4]);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hash32(pub [u8; 32]);

pub const ZERO: Word = Word([0; 4]);
/// Keccak-256 of the empty string.
pub const EMPTY_CODE: Hash32 = Hash32([
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, //
    0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
]);

/// foldhash with a per-map seed; byte strings are hashed in 8-byte and 4-byte pieces.
#[derive(Default)]
pub struct State(foldhash::fast::RandomState);
pub struct PieceHasher(foldhash::fast::FoldHasher<'static>);

impl BuildHasher for State {
    type Hasher = PieceHasher;
    #[inline]
    fn build_hasher(&self) -> PieceHasher {
        PieceHasher(self.0.build_hasher())
    }
}

impl Hasher for PieceHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0.finish()
    }
    #[inline]
    fn write(&mut self, mut bytes: &[u8]) {
        while let Some((piece, rest)) = bytes.split_first_chunk::<8>() {
            self.0.write_u64(u64::from_le_bytes(*piece));
            bytes = rest;
        }
        if let Some((piece, _)) = bytes.split_first_chunk::<4>() {
            self.0.write_u32(u32::from_le_bytes(*piece));
        }
    }
    #[inline]
    fn write_u64(&mut self, v: u64) {
        self.0.write_u64(v)
    }
}

pub struct Code {
    pub bytes: Vec<u8>,
    pub kind: u8,
}

#[derive(Clone)]
pub struct Bytecode(pub Arc<Code>);

pub static EMPTY: OnceLock<Bytecode> = OnceLock::new();
/// A second lazy code object. With only one, LLVM folds the argument of the initializer.
pub static OTHER: OnceLock<Bytecode> = OnceLock::new();

impl Bytecode {
    #[inline(never)]
    pub fn empty() -> Self {
        Bytecode(Arc::new(Code { bytes: vec![0; 33], kind: 0 }))
    }
}

impl Default for Bytecode {
    #[inline]
    fn default() -> Self {
        EMPTY.get_or_init(Bytecode::empty).clone()
    }
}

pub struct Info {
    pub balance: Word,
    pub nonce: u64,
    pub code_hash: Hash32,
    /// 0 in every record made here. Its meaning is unknown.
    pub id: u32,
    pub code: Option<Bytecode>,
}

impl Default for Info {
    #[inline]
    fn default() -> Self {
        let code = Some(Bytecode::default());
        Self { balance: ZERO, nonce: 0, code_hash: EMPTY_CODE, id: 0, code }
    }
}

impl Info {
    fn copy(&self) -> Self {
        Info { balance: self.balance, nonce: self.nonce, code_hash: self.code_hash, id: self.id, code: self.code.clone() }
    }
}

pub struct Slot {
    pub original: Word,
    pub present: Word,
    pub transaction: u32,
    pub cold: bool,
}
pub type Slots = HashMap<Word, Slot, State>;

pub const MISSING: u8 = 0x08;
pub const COLD: u8 = 0x10;
pub const DESTROYED_LOCALLY: u8 = 0x40;
pub const CREATED_LOCALLY: u8 = 0x80;

pub struct Account {
    pub info: Info,
    pub transaction: u32,
    pub slots: Slots,
    pub status: u8,
    pub original: Option<Box<Info>>,
}

const _: () = {
    assert!(offset_of!(Info, balance) == 0 && offset_of!(Info, code_hash) == 0x20 && offset_of!(Info, nonce) == 0x40);
    assert!(offset_of!(Info, code) == 0x48 && offset_of!(Info, id) == 0x50 && size_of::<Info>() == 0x58);
    assert!(offset_of!(Account, slots) == 0 && offset_of!(Account, info) == 0x28 && offset_of!(Account, original) == 0x80);
    assert!(offset_of!(Account, transaction) == 0x88 && offset_of!(Account, status) == 0x8c && size_of::<Account>() == 0x90);
};

/// Stand-in for 0x5c3c370.
impl From<Info> for Account {
    #[inline(never)]
    fn from(info: Info) -> Self {
        let original = Some(Box::new(info.copy()));
        Self { info, transaction: 0, slots: Slots::default(), status: 0, original }
    }
}

impl Account {
    #[inline]
    pub fn missing(transaction: u32) -> Self {
        Self { info: Info::default(), transaction, slots: Slots::default(), status: MISSING, original: None }
    }
    #[inline]
    pub fn mark_warm(&mut self, transaction: u32) {
        self.status &= !COLD;
        self.transaction = transaction;
    }
    /// Stand-in for 0x5c3c6c0.
    #[inline(never)]
    pub fn keep_original(&mut self) {
        self.original = Some(Box::new(self.info.copy()));
    }
    #[inline]
    pub fn clear(&mut self) {
        self.slots.clear();
        self.info = Info::default();
    }
}

pub type WarmList = HashMap<Address, HashMap<Word, u8, State>, State>;
#[repr(C)]
pub struct Warm {
    pub unread: [u64; 5],
    pub list: WarmList,
}

impl Warm {
    /// Stand-in for 0x5bdf8e0.
    #[inline(never)]
    pub fn is_warm(&self, address: &Address) -> bool {
        self.list.contains_key(address)
    }
}

#[derive(Clone, Copy)]
pub struct Row {
    pub balance: Word,
    pub nonce: u64,
    pub code_hash: Hash32,
}

impl From<Row> for Info {
    #[inline]
    fn from(row: Row) -> Self {
        Info { balance: row.balance, nonce: row.nonce, code_hash: row.code_hash, code: None, id: 0 }
    }
}

/// An owned error behind one pointer whose first word leads to its drop function.
#[repr(C)]
pub struct ThinTable {
    pub drop: unsafe fn(NonNull<&'static ThinTable>),
}
pub struct Thin(NonNull<&'static ThinTable>);

impl Drop for Thin {
    #[inline]
    fn drop(&mut self) {
        unsafe { (self.0.as_ref().drop)(self.0) }
    }
}

pub static THIN_DROPS: AtomicU32 = AtomicU32::new(0);
static THIN: ThinTable = ThinTable { drop: drop_thin };
unsafe fn drop_thin(at: NonNull<&'static ThinTable>) {
    drop(Box::from_raw(at.as_ptr()));
    THIN_DROPS.fetch_add(1, Ordering::Relaxed);
}

/// Tags 0 and 1 own nothing, 2 owns a thin box, 3 and 4 own text.
pub enum DbError {
    A,
    B,
    Boxed(Thin),
    Text(String),
    Decode(String),
}

/// Contents of the stand-in database: the root selects the answer.
#[inline(never)]
pub fn answer(root: u64, key: &Address) -> Result<Option<Row>, DbError> {
    match root {
        0 => Ok(None),
        1 => Ok(Some(Row { balance: Word([1, 2, 3, u64::from(key.0[0])]), nonce: 7, code_hash: Hash32([9; 32]) })),
        2 => Err(DbError::A),
        3 => Err(DbError::B),
        4 => Err(DbError::Boxed(Thin(NonNull::from(Box::leak(Box::new(&THIN)))))),
        5 => Err(DbError::Text(format!("{key:?}"))),
        _ => Err(DbError::Decode(format!("{key:?}"))),
    }
}
