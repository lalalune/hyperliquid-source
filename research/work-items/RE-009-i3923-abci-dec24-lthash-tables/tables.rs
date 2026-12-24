//! Clean-room model of the three LtHash table constructors and of the LtHash row expansion in node #115.
//!
//! Compile-only. Names are descriptive, not recovered. The `ext_*` functions stand for bodies
//! that other packets own (prefix scans, database cleanup, the LazyLock initializer).
use lthash::LtHash;
use std::alloc::{GlobalAlloc, Layout};
use std::marker::PhantomData;
use std::sync::LazyLock;
use std::time::Instant;

/// Rows folded per batch by the prefix scan.
const BATCH: usize = 1_000_000;

/// One EVM state table. Each has its own prefix scan and handle cleanup.
pub trait Row: Sized {
    fn scan(db: &Db, batch: usize, zero: LtHash) -> LtHash;
    fn close(handle: &mut Handle<Self>);
}

#[repr(C)]
pub struct Db([u64; 27]);

#[repr(C)]
pub struct Handle<R: Row> {
    prefix: [u64; 4],
    db: Db,
    row: PhantomData<R>,
}

impl<R: Row> Drop for Handle<R> {
    #[inline(never)]
    fn drop(&mut self) {
        R::close(self)
    }
}

#[repr(C)]
pub struct Table<R: Row> {
    handle: Handle<R>,
    hash: LtHash,
}

unsafe extern "Rust" {
    fn ext_mode() -> String;
}

static MODE: LazyLock<String> = LazyLock::new(|| unsafe { ext_mode() });

#[inline(always)]
fn touch_mode() {
    LazyLock::force(&MODE);
}

#[inline(never)]
fn scan<R: Row>(db: &Db, batch: usize, zero: LtHash) -> LtHash {
    R::scan(db, batch, zero)
}

#[inline(always)]
fn rebuild<R: Row>(db: &Db) -> LtHash {
    let start = Instant::now();
    let hash = scan::<R>(db, BATCH, LtHash::zero());
    touch_mode();
    {
        let _checksum = hash.checksum();
    }
    let _elapsed = start.elapsed();
    hash
}

#[inline(always)]
fn with_cached<R: Row>(handle: Handle<R>, cached: Option<&LtHash>) -> Table<R> {
    Table { hash: cached.unwrap().clone(), handle }
}

/// Use the cached hash when the checkpoint has one, otherwise rebuild it from the rows.
pub fn load<R: Row>(handle: Handle<R>, cached: Option<LtHash>) -> Table<R> {
    match cached {
        Some(ref hash) => {
            touch_mode();
            with_cached(handle, Some(hash))
        }
        None => {
            touch_mode();
            Table { hash: rebuild::<R>(&handle.db), handle }
        }
    }
}

macro_rules! rows {
    ($($name:ident $scan:ident $close:ident;)*) => {$(
        pub struct $name;
        unsafe extern "Rust" {
            fn $scan(db: &Db, batch: usize, zero: LtHash) -> LtHash;
            fn $close(handle: &mut Handle<$name>);
        }
        impl Row for $name {
            #[inline(always)]
            fn scan(db: &Db, batch: usize, zero: LtHash) -> LtHash {
                unsafe { $scan(db, batch, zero) }
            }
            #[inline(always)]
            fn close(handle: &mut Handle<Self>) {
                unsafe { $close(handle) }
            }
        }
    )*};
}

rows! {
    Accounts ext_scan_accounts ext_close_accounts;
    Storage ext_scan_storage ext_close_storage;
    Contracts ext_scan_contracts ext_close_contracts;
}

/// Expand one encoded row to 2048 bytes of BLAKE3 output and free the row.
#[inline(never)]
fn expand(encoded: Vec<u8>) -> [u8; 2048] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&encoded);
    let mut output = [0; 2048];
    hasher.finalize_xof().fill(&mut output);
    output
}

/// A direct caller, as in the node: `expand` is never used through a pointer there.
#[no_mangle]
pub fn expand_caller(encoded: Vec<u8>) {
    std::hint::black_box(expand(encoded));
}

/// Keeps the bodies alive; the scans have more than one caller in the node.
#[no_mangle]
pub fn roots() -> [*const (); 6] {
    [
        load::<Accounts> as *const (),
        load::<Storage> as *const (),
        load::<Contracts> as *const (),
        scan::<Accounts> as *const (),
        scan::<Storage> as *const (),
        scan::<Contracts> as *const (),
    ]
}

/// jemalloc entry points as the node links them; left undefined, never run.
struct Jemalloc;
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;
unsafe extern "C" {
    fn _rjem_mallocx(size: usize, flags: i32) -> *mut u8;
    fn _rjem_sdallocx(ptr: *mut u8, size: usize, flags: i32);
}
unsafe impl GlobalAlloc for Jemalloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { _rjem_mallocx(layout.size(), layout.align().trailing_zeros() as i32) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { _rjem_sdallocx(ptr, layout.size(), layout.align().trailing_zeros() as i32) }
    }
}
