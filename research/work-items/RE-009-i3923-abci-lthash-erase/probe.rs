#![allow(dead_code)]
// Static ABI probe. Reuse the previous packet's allocator for error destruction.
include!("allocator.rs");

// Only the start of the read context and the accumulator offsets are known.
#[repr(C)]
pub struct Table {
    header: [u64; 4],
    db: [u64; 27],
    lanes: [u8; 2048],
    count: u64,
    bytes: u64,
}
type Key = [u64; 7];
type Slot = [u64; 4];
type Address = [u8; 20];
type Account = [u64; 9];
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
// External contracts, not implementations of the DB and XOF helpers.
unsafe extern "Rust" {
    fn ext_slot_read(db: &[u64; 27], key: Key) -> Read<Slot>;
    fn ext_account_read(db: &[u64; 27], key: Address) -> Read<Account>;
    fn ext_slot_entry(k: &Key, v: &Slot) -> Vec<u8>;
    fn ext_account_entry(k: &Address, v: &Account) -> Vec<u8>;
    fn ext_expand(data: Vec<u8>) -> [u8; 2048];
    fn ext_erase_slot(t: &mut Table, k: &Key);
    fn ext_erase_account(t: &mut Table, k: &Address);
    fn ext_store(t: &mut Table, pair: (Key, &Slot));
}
impl Table {
    #[inline(always)]
    fn mix<const ADD: bool>(&mut self, v: Vec<u8>) {
        if ADD {
            self.count = self.count.saturating_add(1);
            self.bytes = self.bytes.saturating_add(v.len() as u64);
        } else {
            self.count = self.count.saturating_sub(1);
            self.bytes = self.bytes.saturating_sub(v.len() as u64);
        }
        let output = unsafe { expand(v) };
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
pub unsafe fn remove_slot(t: &mut Table, k: &Key) -> bool {
    match slot_read(&t.db, *k) {
        Ok(None) => return false,
        Ok(Some(ref v)) => t.mix::<false>(slot_entry(k, v)),
        Err(e) => drop(e),
    }
    erase_slot(t, k);
    true
}
#[no_mangle]
pub unsafe fn remove_account(t: &mut Table, k: &Address) -> bool {
    match account_read(&t.db, *k) {
        Ok(None) => return false,
        Ok(Some(ref v)) => t.mix::<false>(account_entry(k, v)),
        Err(e) => drop(e),
    }
    erase_account(t, k);
    true
}
#[no_mangle]
pub unsafe fn update(t: &mut Table, k: &Key, v: &Slot) {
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
    store(t, (*k, v));
}

// Preserve local direct calls in the comparison object. The forwarding
// functions themselves are outside every measured section.
#[inline(never)]
unsafe fn slot_read(db: &[u64; 27], key: Key) -> Read<Slot> {
    ext_slot_read(db, key)
}

#[inline(never)]
unsafe fn account_read(db: &[u64; 27], key: Address) -> Read<Account> {
    ext_account_read(db, key)
}

#[inline(never)]
unsafe fn slot_entry(k: &Key, v: &Slot) -> Vec<u8> {
    ext_slot_entry(k, v)
}

#[inline(never)]
unsafe fn account_entry(k: &Address, v: &Account) -> Vec<u8> {
    ext_account_entry(k, v)
}

#[inline(never)]
unsafe fn expand(data: Vec<u8>) -> [u8; 2048] {
    ext_expand(data)
}

#[inline(never)]
unsafe fn erase_slot(t: &mut Table, k: &Key) {
    ext_erase_slot(t, k)
}

#[inline(never)]
unsafe fn erase_account(t: &mut Table, k: &Address) {
    ext_erase_account(t, k)
}

#[inline(never)]
unsafe fn store(t: &mut Table, pair: (Key, &Slot)) {
    ext_store(t, pair)
}
type Row = (Key, Result<Slot, Error>);
type Scan = (Result<(), Error>, Vec<Row>);
unsafe extern "Rust" {
    fn ext_scan(db: &[u64; 27], prefix: &[u8]) -> Scan;
    fn ext_batch(t: &mut Table, iter: Keys);
}
#[inline(never)]
unsafe fn scan(db: &[u64; 27], prefix: &[u8]) -> Scan {
    ext_scan(db, prefix)
}
#[inline(never)]
unsafe fn batch(t: &mut Table, iter: Keys) {
    ext_batch(t, iter)
}
#[no_mangle]
pub unsafe fn remove_batch(t: &mut Table, prefix: &[u8]) -> usize {
    let rows;
    {
        let s = scan(&t.db, prefix);
        rows = s.1;
        drop(s.0);
    }
    for (key, value) in &rows {
        if let Ok(old) = value {
            let elem = slot_entry(&key.clone(), old);
            t.mix::<false>(elem);
        }
    }
    let len = rows.len();
    batch(t, Keys(rows.into_iter()));
    len
}
struct Keys(std::vec::IntoIter<Row>);
impl Iterator for Keys {
    type Item = Key;
    fn next(&mut self) -> Option<Key> {
        self.0.next().map(|(key, _)| key)
    }
}
