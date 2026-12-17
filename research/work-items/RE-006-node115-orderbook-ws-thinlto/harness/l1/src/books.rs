//! `l1/src/books.rs` and the parts of `Book` (0x120 B) its users read.
//! Field names are inferences; offsets and strides are observed.
/// Slab slot (0x110 B); tag 2 is vacant.
#[repr(C)]
pub struct Slot {
    pub tag: u32,
    _p0: [u8; 0xb0 - 4],
    pub limit_px: u64,
    _p1: [u8; 0xe0 - 0xb8],
    pub sz: u64,
    _p2: [u8; 0xf8 - 0xe8],
    pub user: [u8; 20],
    _p3: u32,
}
const _: [(); 0x110] = [(); core::mem::size_of::<Slot>()];

/// `oid -> slab index` entry of the order-id index map.
#[repr(C)]
pub struct Bucket {
    pub hash: u64,
    pub key: u64,
    pub value: usize,
}

#[repr(C)]
pub struct Book {
    pub entries: Vec<Bucket>,
    _p0: [u8; 0x80 - 0x18],
    pub slots: Vec<Slot>,
    _p1: [u8; 0x108 - 0x98],
    pub mark: u64,
    _p2: [u8; 0x10],
}
const _: [(); 0x120] = [(); core::mem::size_of::<Book>()];

#[derive(Default)]
pub struct Books(pub Vec<Book>);

impl core::ops::Index<usize> for Books {
    type Output = Book;
    #[inline]
    fn index(&self, i: usize) -> &Book {
        &self.0[i]
    }
}

impl Book {
    #[inline(never)]
    pub(crate) fn index_of(&self, oid: u64) -> Option<usize> {
        self.entries.iter().rposition(|e| e.key == oid)
    }
    #[inline]
    pub(crate) fn order(&self, oid: u64) -> Option<&Slot> {
        let i = self.index_of(oid)?;
        self.slots.get(self.entries[i].value).filter(|s| s.tag != 2)
    }
}

/// Per-dex book set (0x200 B).
#[repr(C)]
pub struct PerpDex {
    pub books: Books,
    _pad: [u8; 0x200 - 24],
}
