#![forbid(unsafe_code)]
#![allow(dead_code)]

use core::future::Future;
use core::pin::Pin;
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

// --- Thin-pointer error matching anyhow::Error drop ABI (no unsafe) ---

#[repr(C)]
pub struct ErrVtable {
    pub drop_fn: fn(&ErrRef),
}

#[repr(transparent)]
pub struct ErrRef(pub &'static ErrVtable);

#[repr(transparent)]
pub struct SaveError(pub &'static ErrRef);

impl Drop for SaveError {
    #[inline(always)]
    fn drop(&mut self) {
        (self.0 .0.drop_fn)(self.0);
    }
}

fn noop_err_drop(_: &ErrRef) {}
static ERR_VTABLE: ErrVtable = ErrVtable { drop_fn: noop_err_drop };
static ERR_REF: ErrRef = ErrRef(&ERR_VTABLE);

// --- Node #115 hybrid small-VecDeque / large-BTreeMap container ---

pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}

#[derive(Ord, PartialOrd, Eq, PartialEq)]
pub struct SnapshotKey(pub String);

pub struct SnapshotVal {
    pub a: String,
    pub b: Vec<u64>,
    pub c: u64,
}

const _: [(); 80] = [(); core::mem::size_of::<(SnapshotKey, SnapshotVal)>()];

#[repr(C)]
pub struct Book {
    pub fields: [u64; 4],
}

#[repr(C)]
pub struct Exchange {
    pub pad0: [u8; 0x28],
    pub height: AtomicU64,
    pub pad1: [u8; 0x970 - 0x30],
    pub perp_books: &'static [Book],
    pub pad2: [u8; 0x14e0 - 0x980],
    pub spot_books: &'static [Book],
}

pub struct SnapshotSpec {
    pub coin: Option<String>,
    pub include_users: bool,
    pub include_triggers: bool,
    pub include_extra: bool,
}

#[inline(never)]
fn clone_order_b0(x: &[u8; 0xb0]) -> [u8; 0xb0] {
    *x
}

#[inline(never)]
fn clone_order_b0_alt(x: &[u8; 0xb0]) -> [u8; 0xb0] {
    std::hint::black_box(*x)
}

#[inline(never)]
fn clone_order_a8(x: &[u8; 0xa8]) -> [u8; 0xa8] {
    *x
}

#[inline(never)]
fn clone_order_a8_alt(x: &[u8; 0xa8]) -> [u8; 0xa8] {
    std::hint::black_box(*x)
}

#[inline(never)]
fn save_detailed<T>(
    ex: &Exchange,
    mut coin: Option<String>,
    include_users: bool,
    include_triggers: bool,
    height: Option<u64>,
    path: &str,
    f: fn(&T) -> T,
) {
    if std::hint::black_box(false) {
        panic!();
    }
    coin = std::hint::black_box(coin);
    drop(coin);
    std::hint::black_box((
        ex,
        include_users,
        include_triggers,
        height,
        path,
        f,
        core::mem::size_of::<T>(),
    ));
}

#[inline(never)]
fn make_entry(ex: &&Exchange, b: &Book) -> (SnapshotKey, SnapshotVal) {
    std::hint::black_box((ex, b));
    (
        SnapshotKey(String::new()),
        SnapshotVal {
            a: String::new(),
            b: Vec::new(),
            c: 0,
        },
    )
}

struct ParMap<'a, F> {
    slice: &'a [Book],
    f: F,
}

#[inline(never)]
fn collect_entries<F: Fn(&Book) -> (SnapshotKey, SnapshotVal)>(
    iter: ParMap<'_, F>,
) -> Vec<(SnapshotKey, SnapshotVal)> {
    if std::hint::black_box(false) {
        panic!();
    }
    let mut out = Vec::new();
    for b in iter.slice {
        out.push((iter.f)(b));
    }
    out
}

#[inline(never)]
fn vec_to_l1map(v: Vec<(SnapshotKey, SnapshotVal)>) -> L1Map<SnapshotKey, SnapshotVal> {
    if std::hint::black_box(false) {
        panic!();
    }
    std::hint::black_box(v);
    L1Map::Small(VecDeque::new())
}

#[inline(never)]
#[track_caller]
fn save_file<T>(val: &T, path: &str) -> Result<(), SaveError> {
    if std::hint::black_box(false) {
        panic!();
    }
    std::hint::black_box((val, path, core::panic::Location::caller()));
    if std::hint::black_box(false) {
        Err(SaveError(&ERR_REF))
    } else {
        Ok(())
    }
}

#[inline(always)]
fn save_with_optional_height<T>(val: T, height: Option<u64>, path: &str) {
    let _ = match height {
        None => save_file(&val, path),
        Some(h) => save_file(&(h, &val), path),
    };
}

/// Node #115 0x273bb10 (521 B): Perp L4 snapshot dispatcher (`save_l4_snapshots.rs:51`).
#[inline(never)]
pub fn save_l4_perp(
    spec: Option<SnapshotSpec>,
    ex: &Exchange,
    path: &str,
    include_height: bool,
) {
    let height = if include_height {
        Some(ex.height.load(Ordering::Relaxed))
    } else {
        None
    };
    if let Some(SnapshotSpec {
        include_users,
        include_triggers,
        coin,
        include_extra,
    }) = spec
    {
        if include_extra {
            save_detailed::<[u8; 0xb0]>(
                ex,
                coin,
                include_users,
                include_triggers,
                height,
                path,
                clone_order_b0,
            );
        } else {
            save_detailed::<[u8; 0xa8]>(
                ex,
                coin,
                include_users,
                include_triggers,
                height,
                path,
                clone_order_a8,
            );
        }
    } else {
        let map = {
            let ex = ex;
            vec_to_l1map(collect_entries(ParMap {
                slice: ex.perp_books,
                f: |b: &Book| make_entry(&ex, b),
            }))
        };
        save_with_optional_height(&map, height, path);
    }
}

/// Node #115 0x273bd20 (521 B): Spot L4 snapshot dispatcher (`save_l4_snapshots.rs:51`).
#[inline(never)]
pub fn save_l4_spot(
    spec: Option<SnapshotSpec>,
    ex: &Exchange,
    path: &str,
    include_height: bool,
) {
    let height = if include_height {
        Some(ex.height.load(Ordering::Relaxed))
    } else {
        None
    };
    if let Some(SnapshotSpec {
        include_users,
        include_triggers,
        coin,
        include_extra,
    }) = spec
    {
        if include_extra {
            save_detailed::<[u8; 0xb0]>(
                ex,
                coin,
                include_users,
                include_triggers,
                height,
                path,
                clone_order_b0,
            );
        } else {
            save_detailed::<[u8; 0xa8]>(
                ex,
                coin,
                include_users,
                include_triggers,
                height,
                path,
                clone_order_a8,
            );
        }
    } else {
        let map = {
            let ex = ex;
            vec_to_l1map(collect_entries(ParMap {
                slice: ex.spot_books,
                f: |b: &Book| make_entry(&ex, b),
            }))
        };
        save_with_optional_height(&map, height, path);
    }
}

#[inline(never)]
pub fn keep_generic_edges(ex: &Exchange, path: &str) {
    let map = L1Map::<SnapshotKey, SnapshotVal>::Small(VecDeque::new());
    let mref = &map;
    let _ = save_file(&mref, path);
    let _ = save_file(&(0u64, &mref), path);
    save_detailed::<[u8; 0xb0]>(ex, None, false, false, None, path, clone_order_b0_alt);
    save_detailed::<[u8; 0xa8]>(ex, None, false, false, None, path, clone_order_a8_alt);
}

// --- Node #115 0x2978090 (74 B): AbciStateInfoHandler Box::pin constructor for 0x29780e0 ---

#[repr(C)]
pub struct InnerState {
    _pad0: [u8; 0x10],
    pub meta: u64,
    _pad1: [u8; 0x128],
    pub lock: u64,
}

impl Default for InnerState {
    fn default() -> Self {
        Self {
            _pad0: [0; 0x10],
            meta: 0,
            _pad1: [0; 0x128],
            lock: 0,
        }
    }
}

pub struct AbciStateInfoHandler {
    pub inner: Box<InnerState>,
}

#[inline(never)]
fn leaf_u64(s: &InnerState, ctx: &str) -> u64 {
    std::hint::black_box((s, ctx));
    std::hint::black_box(0u64)
}

impl AbciStateInfoHandler {
    /// Node #115 0x2978090 (74 B): Box::pin constructor wrapping inner poll 0x29780e0.
    #[inline(never)]
    pub fn bp_2978090<'a>(
        &'a self,
        ctx: &'a str,
    ) -> Pin<Box<dyn Future<Output = u64> + Send + 'a>> {
        Box::pin(async move { leaf_u64(&self.inner, ctx) })
    }
}
