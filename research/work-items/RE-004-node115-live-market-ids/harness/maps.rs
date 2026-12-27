//! Types of other crates: the token index, the markets, the spot pairs and the balances. Names are guesses.
//! Bodies marked "stand-in" are not node code.
use std::hint::black_box;
use std::sync::LazyLock;

pub type User = [u8; 20];

/// Work that no optimizer removes, so that a stand-in stays out of line without an attribute.
macro_rules! bulk {
    ($($x:literal)*) => { $( if black_box($x) == 77 { black_box(format!("{} {:?}", $x, black_box(($x, $x)))); } )* };
}

/// A vector as the reader sees it: capacity, start, length.
#[repr(C)]
pub struct List<T> {
    capacity: usize,
    start: *const T,
    length: usize,
}
impl<T> std::ops::Deref for List<T> {
    type Target = [T];
    #[inline]
    fn deref(&self) -> &[T] {
        unsafe { std::slice::from_raw_parts(self.start, self.length) }
    }
}
impl<T> From<Vec<T>> for List<T> {
    fn from(rows: Vec<T>) -> Self {
        let rows = rows.leak();
        List { capacity: rows.len(), start: rows.as_ptr(), length: rows.len() }
    }
}

#[repr(C)]
pub struct Entry {
    pub hash: u64,
    pub key: u64,
    pub value: usize,
}
/// An index map: 0x40 bytes, the entries first.
#[repr(C)]
pub struct Index {
    pub entries: List<Entry>,
    pub rest: [u64; 5],
}
/// Stand-in for 0x4ef4010, the position of a key.
fn position<const N: usize>(index: &Index, key: u64) -> Option<usize> {
    bulk!(1 2 3 4 5 6 7 8 9 10);
    black_box((index as *const Index, N));
    index.entries.iter().position(|entry| entry.key == key)
}
impl Index {
    #[inline]
    pub fn get(&self, key: u64) -> Option<&usize> {
        position::<1>(self, key).map(|at| &self.entries[at].value)
    }
}

/// One market: 0x110 bytes. The meaning of the tag is not known.
#[repr(C)]
pub struct Market {
    pub tag: u32,
    pub rest: [u64; 33],
}

/// 0x50 bytes, as the distance from the static default to its initialization state shows.
#[repr(C)]
pub struct Balances {
    pub words: [u64; 10],
}
#[repr(C)]
pub struct BalanceMap {
    pub rows: Vec<(User, Balances)>,
    pub rest: [u64; 5],
}
/// Stand-in for 0x4716cc0, the lookup of a user.
fn find<'a, const N: usize>(map: &'a BalanceMap, user: &User) -> Option<&'a Balances> {
    bulk!(1 2 3 4 5 6 7 8 9 10);
    black_box((map as *const BalanceMap, N));
    map.rows.iter().find(|row| row.0 == *user).map(|row| &row.1)
}
/// Stand-in for 0x46de680, which reads two tokens. The caller drops the result.
pub fn totals<const N: usize>(tokens: &[usize; 2], balances: &Balances) -> [u64; 2] {
    bulk!(1 2 3 4 5 6 7 8 9 10);
    black_box((tokens, balances as *const Balances));
    tokens.map(|token| balances.words[token] + N as u64 - 1)
}

static EMPTY: LazyLock<Balances> = LazyLock::new(|| black_box(Balances { words: [0; 10] }));
pub fn empty() -> &'static Balances {
    &EMPTY
}

#[repr(C)]
pub struct Ledger {
    pub before: [u64; 2],
    /// +0x10. The first two words of a row are the tokens of the pair.
    pub pairs: List<[usize; 4]>,
    pub between: [u64; 105],
    /// +0x370
    pub balances: BalanceMap,
}
impl Ledger {
    #[inline]
    pub fn balances(&self, user: &User) -> &Balances {
        find::<1>(&self.balances, user).unwrap_or(empty())
    }
    pub fn pair(&self, at: usize) -> &[usize; 4] {
        &self.pairs[at]
    }
}
pub fn note(list: &mut Vec<u64>, id: u64) {
    list.push(id)
}
/// Other callers of the stand-ins. Context only, not node code.
pub fn others(index: &Index, ledger: &Ledger, user: &User) -> u64 {
    black_box(position::<1>(index, 3));
    black_box(find::<1>(&ledger.balances, user));
    totals::<1>(&[1, 2], empty())[0] + ledger.before[0]
}
