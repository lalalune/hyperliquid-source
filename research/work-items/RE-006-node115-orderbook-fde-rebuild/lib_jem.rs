//! Allocating order-book bodies of node 115 (pool "jem", see census.py). Built as an rlib and
//! ThinLTO-linked into a throwaway bin whose global allocator is the jemalloc-shaped shim below,
//! so Vec allocation inlines to direct malloc / sdallocx GOT calls as in the target.
//! Callee bodies are placeholders: only call boundaries and layouts are modelled.

use core::hint::black_box;

/// Global allocator shim with the call shape of a jemalloc GlobalAlloc: requests whose
/// alignment is at most 16 and at most the size go to malloc, others to mallocx with the
/// alignment flag; deallocation is sized (sdallocx). The symbols stay unresolved (never run).
pub mod jemalloc_shim {
    use core::alloc::{GlobalAlloc, Layout};

    // The symbols carry the tikv-jemalloc-sys prefix. LLVM models a plain malloc declaration as
    // the C allocator, which cannot touch caller memory, and then sinks field copies across it;
    // the prefixed symbols are opaque, so copies are made before the call as in node 115
    // (observed in 0x22eea60, which reads the order user bytes before its first malloc).
    unsafe extern "C" {
        #[link_name = "_rjem_malloc"]
        fn malloc(size: usize) -> *mut u8;
        #[link_name = "_rjem_mallocx"]
        fn mallocx(size: usize, flags: i32) -> *mut u8;
        #[link_name = "_rjem_sdallocx"]
        fn sdallocx(ptr: *mut u8, size: usize, flags: i32);
    }

    const MIN_ALIGN: usize = 16;

    #[inline]
    fn flags(align: usize, size: usize) -> i32 {
        if align <= MIN_ALIGN && align <= size { 0 } else { align.trailing_zeros() as i32 }
    }

    pub struct Jemalloc;

    // SAFETY: forwards to the C allocator ABI; the build only inspects code, nothing runs.
    unsafe impl GlobalAlloc for Jemalloc {
        #[inline]
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            match flags(l.align(), l.size()) {
                0 => unsafe { malloc(l.size()) },
                f => unsafe { mallocx(l.size(), f) },
            }
        }

        #[inline]
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { sdallocx(p, l.size(), flags(l.align(), l.size())) }
        }
    }

    #[global_allocator]
    static ALLOC: Jemalloc = Jemalloc;
}

/// Error envelope; Result<(), L1Err> is 0x70 B with the Ok niche at tag 0x1a2.
#[repr(u16)]
pub enum L1Err {
    Pad([u128; 6]) = 0,
    Msg1(String) = 1,
    List2(Vec<String>) = 2,
    Dyn3(Box<dyn core::any::Any + Send>) = 3,
    /// Error carrying a static message (seen with "quote token is not currently enabled").
    Str(&'static str) = 0xee,
    /// Fieldless error returned for token 0 (its return path stores the same message words: the
    /// payload is undefined for this variant and LLVM merges the two return blocks).
    QuoteZero = 0x101,
    Oid(act::E, u32) = 0xc9,
    /// Asset neither in the listed map nor with a quote token (timed placement).
    NotListed(usize) = 0x66,
    SpotOff = 0x108,
    UnknownPdi = 0x156,
    Last = 0x1a1,
}

const _: [(); 0x70] = [(); core::mem::size_of::<Result<(), L1Err>>()];

/// Spot Book (0x120 B).
#[repr(C)]
pub struct Book {
    _p0: [u64; 7],
    pub users: act::UMap,
    _p1: [u64; 10],
    /// Quote state read by the timed placement (+0xa8).
    pub quotes: plc::Quotes,
    _p2: [u64; 0x120 / 8 - 25],
}

/// Element of the 0x158-byte vector at exchange +0xa8; role unknown. Its Vec<usize> at +0x50
/// holds spot book indices.
#[repr(C)]
pub struct Group {
    _p0: [u8; 0x50],
    pub books: Vec<usize>,
    _p1: [u8; 0x158 - 0x68],
}

/// Field whose destructor may unwind (the target keeps a panic_in_cleanup terminate pad).
pub struct UnwindDrop(pub u64);

impl Drop for UnwindDrop {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 0xdead_beef {
            panic!("drop");
        }
    }
}

/// Pending book event (layout beyond the drop behaviour not modelled).
pub struct Ev(pub [u64; 0x2b0 / 8], pub UnwindDrop);

/// Object 0x210 B past the spot book vector (receiver of target 0x5a1c770 / twin).
#[repr(C)]
pub struct Side(pub [u64; 4]);

unsafe extern "Rust" {
    /// Validator reached through the GOT (slot 0x64e7d10 in node 115): (&meta, group, user).
    #[link_name = "ob_jem_validate"]
    fn validate(meta: &Vec<Pair>, group: usize, user: [u8; 20]) -> Result<(), L1Err>;
}

macro_rules! exchange {
    ($ex:ident, $books:expr) => {
        /// Exchange state: interior-mutable depth counter at +0x58 (so &Self is not read-only
        /// and the book vector is reloaded per iteration), the pair vector at +0x90 (also the
        /// validator's first argument), the group vector at +0xa8, the quote-token map at
        /// +0x378, the spot books, the Side object 0x210 B after them and a book-indexed map
        /// 0x560 B after them.
        #[repr(C)]
        pub struct $ex {
            _p0: [u8; 0x58],
            pub depth: core::cell::Cell<u64>,
            /// 12-byte value at +0x60 copied into the order-entry record (0x2415580 family).
            pub k: [u32; 3],
            _pa: [u8; 0x90 - 0x6c],
            pub meta: Vec<Pair>,
            pub groups: Vec<Group>,
            _p2: [u8; 0x378 - 0xc0],
            pub quote_tokens: SmallMap<u64, u8>,
            _p2b: [u8; $books - 0x3318 - 0x398],
            pub assets: act::Assets,
            _p2c: [u8; 0x3318 - 0x2f80 - 0x20],
            pub count: core::cell::Cell<u64>,
            /// Saturating placed / accepted counters of the timed placement (0x2c6b3b0 family).
            pub placed: core::cell::Cell<u64>,
            pub accepted: core::cell::Cell<u64>,
            _p2d: [u8; 0x2f80 - 24],
            pub spot_books: Vec<Book>,
            _p3: [u8; 0x210 - 24],
            pub side: Side,
            _p4: [u8; 0x4f0 - 0x210 - 0x20],
            /// Listed-asset map read by the timed placement (ExM +0x3fc8).
            pub listed: plc::AssetSet,
            _p4b: [u8; 0x560 - 0x4f0 - 0x20],
            pub book_map: SmallMap<usize, [u64; 9]>,
            _p5: [u8; 0x7a0 - 0x580],
            pub observer: Option<Box<dyn act::Obs>>,
            _p6: [u8; 0x7d4 - 0x7b0],
            pub spot_off: bool,
        }

        impl $ex {
            /// Book-side cancel placeholder (target 0x58f46b0 and twin).
            #[inline(never)]
            pub fn book_cancel(b: &Book, mut user: [u8; 20], all: bool, ex: &Self, ev: &mut Vec<Ev>, why: u8) {
                if black_box(why) == 0xff {
                    panic!("book cancel");
                }
                black_box(&mut user);
                black_box((b, all, ex, ev));
            }

            /// Side cancel placeholder (target 0x5a1c770 and twin).
            #[inline(never)]
            pub fn side_cancel(side: &Side, mut user: [u8; 20], all: u64, book: usize, ex: &Self, ev: &mut Vec<Ev>) {
                if black_box(book) == usize::MAX {
                    panic!("side cancel");
                }
                black_box(&mut user);
                black_box((side, all, ex, ev));
            }

            /// Event commit placeholder (target 0x593be40 and twin).
            #[inline(never)]
            pub fn flush(ev: Vec<Ev>, ex: &Self) {
                if black_box(ev.len()) == usize::MAX {
                    panic!("flush");
                }
                black_box((ev, ex));
            }
        }
    };
}
exchange!(ExL, 0x4648);
exchange!(ExM, 0x3ad8);

/// Validate (group, user); if all, cancel the user on every spot book listed by the group (a copy
/// of its index vector, made with the given method, is iterated), one event batch per book.
/// The node 115 copies differ only in how the index vector copy is lowered: 0x55c7b00 / 0x55c7e10
/// carry the overflow-checked allocation of to_vec, 0x2c55040 the unchecked one with an
/// early exit for an empty vector, which this rebuild gets from clone (a device, not recovered source).
macro_rules! group_cancel {
    ($ex:ident, $name:ident, $copy:ident) => {
        impl $ex {
            #[inline(never)]
            pub fn $name(&self, group: usize, user: &[u8; 20], all: bool) -> Result<(), L1Err> {
                // SAFETY: placeholder call boundary; never executed.
                unsafe { validate(&self.meta, group, *user) }?;
                if all {
                    let ids: Vec<usize> = self.groups.get(group).unwrap().books.$copy();
                    for id in ids {
                        let mut pending = Vec::new();
                        let book = self.spot_books.get(id).unwrap();
                        Self::book_cancel(book, *user, true, self, &mut pending, 0x10);
                        Self::side_cancel(&self.side, *user, 1, id, self, &mut pending);
                        Self::flush(pending, self);
                    }
                }
                Ok(())
            }
        }
    };
}
group_cancel!(ExL, ob_cancel_user_books_t55c7b00, to_vec);
group_cancel!(ExM, ob_cancel_user_books_t55c7e10, to_vec);
group_cancel!(ExM, ob_cancel_user_books_t2c55040, clone);

/// Element of the vector at exchange +0x90 (0x20 B); the word at +8 holds a quote token.
#[repr(C)]
pub struct Pair {
    pub a: u64,
    pub quote: u64,
    _p: [u64; 2],
}

/// Map that is a sorted VecDeque while small and a BTreeMap when large; the Large variant lives
/// in the VecDeque capacity niche (capacity word 0x8000000000000000).
pub enum SmallMap<K, V> {
    Small(std::collections::VecDeque<(K, V)>),
    Large(std::collections::BTreeMap<K, V>),
}

/// Placeholder for the out-of-line VecDeque binary search (target 0x4556d70).
#[inline(never)]
pub fn dq_search(d: &std::collections::VecDeque<(u64, u8)>, k: &u64) -> Result<usize, usize> {
    black_box((d, k));
    black_box(Ok(0))
}

impl SmallMap<u64, u8> {
    /// Inlined lookup: BTreeMap search inline, VecDeque search out of line.
    #[inline]
    pub fn get(&self, k: &u64) -> Option<&u8> {
        match self {
            SmallMap::Small(d) => match dq_search(d, k) {
                Ok(i) => d.get(i).map(|e| &e.1),
                Err(_) => None,
            },
            SmallMap::Large(m) => m.get(k),
        }
    }

    /// Placeholder (target 0x3cd8900).
    #[inline(never)]
    pub fn insert(&mut self, k: u64, v: u8) -> Option<u8> {
        if black_box(k) == u64::MAX {
            panic!("insert");
        }
        black_box((self, v));
        black_box(None)
    }
}

impl SmallMap<usize, [u64; 9]> {
    /// By-value key wrapper (its key slot is dead before the per-book event vector starts).
    #[inline]
    pub fn remove(&mut self, k: usize) -> Option<[u64; 9]> {
        self.remove_ref(&k)
    }

    /// Placeholder (target 0x3ce6d20; may unwind).
    #[inline(never)]
    pub fn remove_ref(&mut self, k: &usize) -> Option<[u64; 9]> {
        if black_box(*k) == usize::MAX {
            panic!("remove");
        }
        black_box((self, k));
        black_box(None)
    }
}

/// Indices of the +0x90 entries whose quote word equals the token. Returned as an iterator that
/// the caller binds to a local (the binding outlives the loop, so its stack slot is not shared) and
/// collects; the collect instance is shared by the ExL and ExM bodies and stays out of line.
#[inline]
pub fn quote_books<'a>(meta: &'a Vec<Pair>, token: &'a u64) -> impl Iterator<Item = usize> + 'a {
    (0..meta.len()).filter(move |&i| meta[i].quote == *token)
}

const QUOTE_OFF: &str = "quote token is not currently enabled";

macro_rules! quote_helpers {
    ($ex:ident) => {
        impl $ex {
            /// State of a quote token (key by value; the map lookup takes it by reference).
            #[inline]
            pub fn quote_state(&self, token: u64) -> Option<&u8> {
                self.quote_tokens.get(&token)
            }

            /// Token 0 is rejected; otherwise the token must be present with state other than 1.
            #[inline]
            pub fn check_quote_on(&self, token: u64) -> Result<(), L1Err> {
                if token == 0 {
                    return Err(L1Err::QuoteZero);
                }
                if matches!(self.quote_state(token), None | Some(1)) {
                    return Err(L1Err::Str(QUOTE_OFF));
                }
                Ok(())
            }

            /// Book-side placeholder (targets 0x23e8450 / 0x58f9f90 / 0x58fa5b0).
            #[inline(never)]
            pub fn book_quote_cancel(b: &Book, ex: &Self, ev: &mut Vec<Ev>) {
                if black_box(ev.len()) == usize::MAX {
                    panic!("book");
                }
                black_box((b, ex, ev));
            }

            /// Side placeholder (targets 0x2d324a0 / 0x5a16b10 / 0x5a17790).
            #[inline(never)]
            pub fn side_quote_cancel(side: &Side, book: usize, ex: &Self, ev: &mut Vec<Ev>) {
                if black_box(book) == usize::MAX {
                    panic!("side");
                }
                black_box((side, ex, ev));
            }
        }
    };
}
quote_helpers!(ExL);
quote_helpers!(ExM);

/// Switch a quote token off (state 1) and, for every +0x90 entry quoted in it, drop the book-map
/// entry and run the book and side placeholders with one event batch per book. Names are
/// inferences from the error message; the three node 115 copies are identical up to addresses.
macro_rules! quote_off {
    ($ex:ident, $name:ident) => {
        impl $ex {
            #[inline(never)]
            pub fn $name(&mut self, token: u64) -> Result<(), L1Err> {
                self.check_quote_on(token)?;
                let meta = &self.meta;
                self.quote_tokens.insert(token, 1);
                let quoted = quote_books(meta, &token);
                let ids: Vec<usize> = quoted.collect();
                for id in ids {
                    self.book_map.remove(id);
                    let mut pending = Vec::new();
                    let book = self.spot_books.get(id).unwrap();
                    Self::book_quote_cancel(book, self, &mut pending);
                    Self::side_quote_cancel(&self.side, id, self, &mut pending);
                    Self::flush(pending, self);
                }
                Ok(())
            }
        }
    };
}
quote_off!(ExL, ob_quote_off_t55c49c0);
quote_off!(ExM, ob_quote_off_t55c46c0);
quote_off!(ExM, ob_quote_off_t2c53550);

/// Price context read by 0x3c11b90 (and siblings 0x3c11290 / 0x3c11570). Layouts are
/// inferred from field offsets: a 0x20-B record vector at +0x10 (first word = key), two IndexMaps
/// (indexmap 2 shape: entries Vec, raw table, two-word hasher; len-1 fast path; non-inlined hash
/// 0x47172c0 and probes 0x3ed2180 / 0x3ed2280) at +0x58 and +0xe8, and a BTreeSet<u64> at +0x210.
pub mod pxctx {
    use core::hint::black_box;
    use std::collections::BTreeSet;

    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct Hs(pub u64, pub u64);

    #[inline(never)]
    pub fn hash_one(h: Hs, key: u64) -> u64 {
        black_box(h.0 ^ h.1 ^ key)
    }

    pub trait Entry {
        type V;
        fn key(&self) -> u64;
        fn value(&self) -> &Self::V;
    }

    #[repr(C)]
    pub struct B1 {
        pub hash: u64,
        pub key: u64,
        pub value: u64,
    }
    impl Entry for B1 {
        type V = u64;
        fn key(&self) -> u64 { self.key }
        fn value(&self) -> &u64 { &self.value }
    }

    #[repr(C)]
    pub struct B2 {
        pub value: [u64; 0x90 / 8],
        pub hash: u64,
        pub key: u64,
    }
    impl Entry for B2 {
        type V = [u64; 0x90 / 8];
        fn key(&self) -> u64 { self.key }
        fn value(&self) -> &Self::V { &self.value }
    }

    #[repr(C)]
    pub struct Core<B> {
        pub entries: Vec<B>,
        pub table: [u64; 4],
    }

    impl<B> Core<B> {
        #[inline(never)]
        pub fn find(&self, hash: u64, key: &u64) -> Option<usize> {
            black_box((self, hash, key));
            black_box(None)
        }
    }

    #[repr(C)]
    pub struct IdxMap<B> {
        pub core: Core<B>,
        pub hasher: Hs,
    }

    impl<B: Entry> IdxMap<B> {
        #[inline]
        pub fn get_index_of(&self, key: &u64) -> Option<usize> {
            match self.core.entries.as_slice() {
                [] => None,
                [x] => (*key == x.key()).then_some(0),
                _ => {
                    let h = hash_one(self.hasher, *key);
                    self.core.find(h, key)
                }
            }
        }
        #[inline]
        pub fn get(&self, key: &u64) -> Option<&B::V> {
            if let Some(i) = self.get_index_of(key) {
                Some(self.core.entries[i].value())
            } else {
                None
            }
        }
    }

    #[repr(C)]
    pub struct Meta(pub u64, pub [u64; 3]);

    #[repr(C)]
    pub struct Cx {
        _p0: [u8; 0x10],
        pub metas: Vec<Meta>,
        _p1: [u8; 0x58 - 0x28],
        pub m1: IdxMap<B1>,
        _p2: [u8; 0xe8 - 0xa0],
        pub m2: IdxMap<B2>,
        _p3: [u8; 0x210 - 0x130],
        pub halted: BTreeSet<u64>,
    }

    #[repr(C)]
    pub struct Bk {
        pub a: [u64; 0xa8 / 8],
        pub b: [u64; (0x120 - 0xa8) / 8],
    }

    #[derive(Clone, Copy)]
    pub struct Out(pub [u64; 2]);

    #[inline(never)]
    pub fn best(b: &[u64; (0x120 - 0xa8) / 8], a: &[u64; 0xa8 / 8]) -> Out {
        black_box((a, b));
        black_box(Out([0; 2]))
    }

    pub enum VErr { A, B, C }

    unsafe extern "Rust" {
        #[link_name = "ob_jem_px_validate"]
        fn validate(m: &Vec<Meta>, idx: usize, books: &Vec<Bk>) -> Result<(u64, Out), VErr>;
    }

    /// 0x3c11b90: if the key of record idx is not in the set, maps through the first IndexMap to a value
    /// present in the second, the GOT validator (slot 0x64e9620) is asked; its Ok payload is returned.
    /// Otherwise the two-word result of 0x46df360 over books[idx] (+0xa8 part, +0 part) is returned.
    /// The validator taking idx and books is inferred: both are still in rdx / rcx at the call, and
    /// only that signature reproduces the target register assignment (see offline.log).
    #[inline(never)]
    pub fn ob_ctx_px_t3c11b90(ex: &Cx, idx: usize, books: &Vec<Bk>) -> Out {
        let key = ex.metas[idx].0;
        let live = !ex.halted.contains(&key)
            && match ex.m1.get(&key) {
                Some(&v) => ex.m2.get(&v).is_some(),
                None => false,
            };
        if live {
            if let Ok((_, px)) = unsafe { validate(&ex.metas, idx, books) } {
                return px;
            }
        }
        let b = &books[idx];
        best(&b.b, &b.a)
    }

    #[derive(Clone, Copy)]
    pub struct Lv(pub [u64; 2]);

    unsafe extern "Rust" {
        #[link_name = "ob_jem_px_levels"]
        fn levels(m: &IdxMap<B1>, a: u64, idx: usize, books: &Vec<Bk>, metas: &Vec<Meta>) -> Option<[core::num::NonZeroU64; 2]>;
        #[link_name = "ob_jem_px_fallback"]
        fn fallback(b: &Bk) -> u64;
    }

    #[inline(never)]
    pub fn col<I: Iterator<Item = u64>>(it: I) -> Vec<u64> {
        it.collect()
    }

    #[inline(never)]
    pub fn pick(v: &[u64]) -> u64 {
        let v = black_box(v);
        if black_box(v.len()) == 7 {
            panic!()
        }
        black_box(0)
    }

    /// 0x3c11570: same live test as 0x3c11b90; when live, the GOT validator (slot 0x64e9620) Ok
    /// payload (a, px) is handed with the first IndexMap to the GOT levels call (slot 0x64e9600),
    /// whose Some([NonZeroU64; 2]) is chained after the doubled non-zero px words and collected
    /// into a Vec<u64> (sysroot from_iter 0x3dd6950, kept out of line by col); the non-zero result
    /// of 0x452aec0 over it is returned, else the GOT book fallback (slot 0x64e9558) over books[idx].
    /// Names and the doubled-item closure are inferred from the collect iterator layout (0x90 B).
    #[inline(never)]
    pub fn ob_ctx_lv_t3c11570(ex: &Cx, idx: usize, books: &Vec<Bk>) -> u64 {
        let live = {
            let key = ex.metas[idx].0;
            !ex.halted.contains(&key)
                && match ex.m1.get(&key) {
                    Some(&v) => ex.m2.get(&v).is_some(),
                    None => false,
                }
        };
        let r = if live {
            (|| -> Option<core::num::NonZeroU64> {
                let (a, px) = unsafe { validate(&ex.metas, idx, books) }.ok()?;
                let lv = unsafe { levels(&ex.m1, a, idx, books, &ex.metas) }?;
                let v: Vec<u64> = col(px.0.iter().flat_map(|&p| core::num::NonZeroU64::new(p)).flat_map(|p| [p, p]).chain(lv.iter().copied()).map(|n| n.get()));
                core::num::NonZeroU64::new(pick(&v))
            })()
        } else {
            None
        };
        match r {
            Some(r) => r.get(),
            None => unsafe { fallback(&books[idx]) },
        }
    }
    #[inline(never)]
    pub fn best3(b: &[u64; (0x120 - 0xa8) / 8]) -> [u64; 3] {
        black_box(b);
        black_box([0; 3])
    }

    #[inline]
    pub fn mid2(a: u64, b: u64) -> u64 {
        if a == 0 || b == 0 { 0 } else { a.midpoint(b) }
    }

    /// 0x3c11290: book mid price. Same key / halted / IndexMap chain as 0x3c11b90, but the three
    /// outcomes stay apart: key unknown to the first map -> midpoint of the two words 0x46dfb90
    /// returns for books[idx] (side +0xa8, by sret), 0 when either is 0; halted, or mapped value
    /// absent from the second map -> 0x46dfb90 is still called and 0 is returned; otherwise the
    /// GOT validator (slot 0x64e9620) Ok px midpoint (0 on Err or a zero side). The one shared
    /// books[idx] panic site and the slot sharing of the mapped value with the call buffers fix
    /// the closure and the scoped match; best3's third word is an inferred placeholder that only
    /// forces the sret return.
    #[inline(never)]
    pub fn ob_ctx_mid_t3c11290(ex: &Cx, idx: usize, books: &Vec<Bk>) -> u64 {
        let bk = || &books[idx];
        let key = ex.metas[idx].0;
        if !ex.halted.contains(&key) {
            let oracle = match ex.m1.get(&key) {
                None => None,
                Some(&v) => Some(ex.m2.get(&v).is_some()),
            };
            match oracle {
                None => {
                    let o = best3(&bk().b);
                    return mid2(o[0], o[1]);
                }
                Some(true) => {
                    return (|| -> Option<u64> {
                        let (_, px) = unsafe { validate(&ex.metas, idx, books) }.ok()?;
                        let a = core::num::NonZeroU64::new(px.0[0])?;
                        let b = core::num::NonZeroU64::new(px.0[1])?;
                        Some(a.get().midpoint(b.get()))
                    })()
                    .unwrap_or(0);
                }
                Some(false) => {}
            }
        }
        best3(&bk().b);
        0
    }
}

/// `l1/src/books.rs:14:16` (0x2360700): a list of book indices collected into
/// `(index, &books[index])` pairs. The iterator (slice begin, end, `&Vec<Book>`) is passed by
/// reference; each element is a checked `books[i]` (one panic site).
pub mod bookrefs {
    use crate::Book;

    #[inline(never)]
    pub fn ob_book_refs_t2360700<'a, F>(it: core::iter::Map<core::slice::Iter<'a, usize>, F>) -> Vec<(usize, &'a Book)>
    where
        F: FnMut(&'a usize) -> (usize, &'a Book),
    {
        it.collect()
    }

    pub fn book_refs<'a>(idx: &'a [usize], books: &'a Vec<Book>) -> Vec<(usize, &'a Book)> {
        ob_book_refs_t2360700(idx.iter().map(|&i| (i, &books[i])))
    }
}

/// `l1/src/books.rs:14:16` closure 0x3d987f0 (834 B): per-asset sweep step. Reads the u64
/// value for the asset from a SmallMap at Sx+0xf0 (Small: out-of-line VecDeque search 0x45547e0;
/// Large: std BTreeMap search_tree 0x35bd660 kept out of line, modelled as an opaque
/// `search_tree` whose GoDown arm is tested first), the book value at books[asset % 10000]+0x118
/// (0 without books), then calls the producer 0x447c620 (track_caller, two stack args). On Some(s)
/// it pushes s and a formatted line (tag, asset id as u32, flag) to the output Vec and returns
/// false; on None it returns true. Inferred: field names, the producer signature and the
/// placeholder bodies. Observed spellings that fix the bytes: `let Some(s) = .. else` (the result
/// slot then shares the search buffer), an inline `line` helper (gives the String lifetime
/// markers; parameter order fixes the byte slots) and `a / 10000 == 0` in the asset id.

pub mod sweep {
    use core::hint::black_box;
    use std::collections::VecDeque;

    #[inline(never)]
    pub fn dq_search2(d: &VecDeque<(u64, u64)>, k: &u64) -> Result<usize, usize> {
        black_box((d, k));
        black_box(Ok(0))
    }

    #[repr(C)]
    pub struct Leaf {
        pub parent: *const Leaf,
        pub keys: [u64; 11],
        pub vals: [u64; 11],
        pub parent_idx: u16,
        pub len: u16,
    }

    pub struct Tree {
        pub root: Option<core::ptr::NonNull<Leaf>>,
        pub height: usize,
        pub len: usize,
    }

    pub enum Map {
        Small(VecDeque<(u64, u64)>),
        Large(Tree),
    }

    pub struct Handle {
        pub node: core::ptr::NonNull<Leaf>,
        pub height: usize,
        pub idx: usize,
    }

    pub enum Search {
        Found(Handle),
        GoDown(Handle),
    }

    #[inline(never)]
    pub fn search_tree(root: core::ptr::NonNull<Leaf>, height: usize, key: &u64) -> Search {
        black_box((height, key));
        black_box(Search::GoDown(Handle { node: root, height: 0, idx: 0 }))
    }

    impl Map {
        #[inline]
        pub fn get(&self, k: &u64) -> Option<&u64> {
            match self {
                Map::Small(d) => match dq_search2(d, k) {
                    Ok(i) => d.get(i).map(|e| &e.1),
                    Err(_) => None,
                },
                Map::Large(t) => {
                    let root = t.root?;
                    let r = search_tree(root, t.height, k);
                    if let Search::GoDown(..) = r {
                        return None;
                    }
                    match r {
                        Search::Found(h) => Some(unsafe { &*(*h.node.as_ptr()).vals.as_ptr().add(h.idx) }),
                        _ => None,
                    }
                }
            }
        }
    }

    #[repr(C)]
    pub struct Sx {
        pub _p0: [u8; 0xf0],
        pub m: Map,
    }

    #[repr(C)]
    pub struct Bk {
        pub _p0: [u64; 0x118 / 8],
        pub v: u64,
    }

    #[inline(never)]
    #[track_caller]
    pub fn produce(sx: &Sx, asset: usize, flag: u8, a: u64, mv: u64, bv: u64) -> Option<String> {
        if black_box(a) == 7 {
            panic!()
        }
        black_box((sx, asset, flag, mv, bv, core::panic::Location::caller()));
        black_box(None)
    }

    #[inline]
    fn asset_u32(a: usize) -> u32 {
        if a / 10000 == 0 { a as u32 } else if a > 99_899_999 { u32::MAX } else { (a + 100000) as u32 }
    }

    #[inline]
    fn line(f: u8, a: usize, t: bool) -> String {
        format!("{}{}{}", t, asset_u32(a), f)
    }

    pub struct Env<'a> {
        pub ctx: &'a (&'a Sx, &'a Option<&'a Vec<Bk>>),
        pub flag: &'a u8,
        pub out: &'a mut Vec<String>,
        pub tag: &'a bool,
    }

    #[inline(never)]
    pub fn ob_sweep_t3d987f0(env: &mut Env, asset: usize, a: u64) -> bool {
        let flag = *env.flag;
        let (sx, books) = *env.ctx;
        let mv = sx.m.get(&(asset as u64)).copied().unwrap_or(0);
        let bv = match books {
            Some(b) => b[asset % 10000].v,
            None => 0,
        };
        let Some(s) = produce(sx, asset, flag, a, mv, bv) else {
            return true;
        };
        let out = &mut *env.out;
        let tag = env.tag;
        out.push(s);
        let f = *env.flag;
        let t = *tag;
        out.push(line(f, asset, t));
        false
    }

    /// Three pending lists swept in order with phase flags 0, 1 and 2 (0x366ce20): each is
    /// filtered in place by the sweep step (kept when it returns true); output lines go to the
    /// shared vector at +0x50, the tag byte at +0x48 is copied once.
    #[repr(C)]
    pub struct Lists {
        pub l0: Vec<(usize, u64)>,
        pub l1: Vec<(usize, u64)>,
        pub l2: Vec<(usize, u64)>,
        pub tag: bool,
        pub out: Vec<String>,
    }

    #[inline(never)]
    pub fn ob_sweep_all_t366ce20(l: &mut Lists, sx: &Sx, books: &Option<&Vec<Bk>>) {
        let ctx = (sx, books);
        let tag = l.tag;
        sweep_list(&mut l.l0, &ctx, 0, &mut l.out, &tag);
        sweep_list(&mut l.l1, &ctx, 1, &mut l.out, &tag);
        sweep_list(&mut l.l2, &ctx, 2, &mut l.out, &tag);
    }

    #[inline]
    fn sweep_list(list: &mut Vec<(usize, u64)>, ctx: &(&Sx, &Option<&Vec<Bk>>), flag: u8, out: &mut Vec<String>, tag: &bool) {
        let mut env = Env { ctx, flag: &flag, out, tag };
        list.retain(|&(a, x)| ob_sweep_t3d987f0(&mut env, a, x));
    }
}

/// Near miss, no window: `l1/src/books.rs` order-entry step 0x2415580 (635 B; ExL twin 0x5938ac0 and
/// ExM twin 0x5938d40 have the same shape). Takes an out pointer (passed through, no sret) and a
/// by-value argument record; computes px = opt.unwrap_or(c), indexes the spot book by the order's
/// asset, builds a 0xc8-byte entry (order copy, empty Vec, None, &meta, px, ex.k, user) for the
/// callee 0x23da5f0, then calls 0x23171a0 with eight references and drops the 0xa8-byte result
/// (0x2437740). The order copy is a branchy per-variant copy: rustc 1.95 folds a derived clone of
/// a concrete enum into a plain copy at MIR level, so this rebuild converts into a second type
/// (`O2`/`K2`) with a full identity match on the kind (tag byte forwarded unchanged in the
/// non-payload arm). Field `b` is pointer-typed: with two adjacent u64 fields LLVM pairs the a/b
/// loads into one 16-byte move, the target loads them as two scalars. Field names, types and the
/// conversion are devices, not recovered source. Remaining differences: `census.py --diff 0x2415580`.

pub mod ordnew {
    use core::hint::black_box;
    use crate::{Book, ExM, Pair};

    #[derive(Clone)]
    #[repr(u8)]
    pub enum Kind { A, B, C([u8; 6]) }

    #[derive(Clone)]
    #[repr(C)]
    pub struct Order { pub a: u64, pub b: *const u8, pub c: u64, pub d: u8, pub k: Kind, pub f: u64, pub asset: usize, pub g: u8, pub h: u8, pub cl: Option<[u8; 16]> }

    #[repr(u8)]
    pub enum K2 { A, B, C([u8; 6]) }
    #[repr(C)]
    pub struct O2 { pub a: u64, pub b: *const u8, pub c: u64, pub d: u8, pub k: K2, pub f: u64, pub asset: usize, pub g: u8, pub h: u8, pub cl: Option<[u8; 16]> }
    impl From<&Order> for O2 {
        #[inline]
        fn from(o: &Order) -> O2 {
            { let (c, d, k) = (o.c, o.d, match o.k { Kind::A => K2::A, Kind::B => K2::B, Kind::C(x) => K2::C(x) }); O2 { a: o.a, b: o.b, c, d, k, f: o.f, asset: o.asset, g: o.g, h: o.h, cl: match o.cl { Some(x) => Some(x), None => None } } }
        }
    }
    #[repr(C)]
    pub struct W { pub s: String, pub z: [u64; 4] }

    #[repr(C)]
    pub struct S<'a> { pub o: O2, pub v: Vec<u64>, pub w: Option<W>, pub meta: &'a Vec<Pair>, pub px: u64, pub k: [u32; 3], pub user: [u8; 20] }

    pub struct R(pub [u64; 0x15]);
    impl Drop for R {
        #[inline(never)]
        fn drop(&mut self) {
            if black_box(self.0[0]) == 0xdead_beef { panic!("R"); }
        }
    }
    pub struct Out(pub [u64; 8]);

    #[repr(C)]
    pub struct Env<'a> { pub g: &'a u8, pub x: &'a [u64; 2], pub ex: &'a ExM, pub c: &'a u64, pub px: &'a u64, pub r: &'a R, pub f: &'a f64, pub opt: &'a Option<u64> }

    #[repr(C)]
    pub struct Args<'a> { pub opt: Option<u64>, pub order: &'a Order, pub ex: &'a ExM, pub x: [u64; 2], pub c: u64, pub f: f64, pub user: [u8; 20] }

    #[inline(never)]
    pub fn mk(book: &Book, s: S) -> R {
        if black_box(s.px) == u64::MAX { panic!("mk"); }
        black_box((book, &s));
        R(black_box([0; 0x15]))
    }

    #[inline(never)]
    pub fn run(out: &mut Out, e: Env) {
        if black_box(*e.c) == u64::MAX { panic!("run"); }
        black_box((out, &e));
    }

    #[inline(never)]
    pub fn ob_ordnew_t2415580(out: &mut Out, a: Args) {
        let Args { x, c, opt, f, order, ex, user } = a;
        let px = opt.unwrap_or(c);
        let asset = order.asset;
        let g = order.g;
        let book = &ex.spot_books[asset];
        let r = mk(book, S { o: O2::from(order), v: Vec::new(), w: None, meta: &ex.meta, px, k: ex.k, user });
        run(out, Env { g: &g, x: &x, ex, c: &c, px: &px, r: &r, f: &f, opt: &opt });
    }
}

/// Keeps the entry points reachable from the throwaway bin.
/// Near miss for 0x469f430 (991 B): best bid/ask of a book (sides = SmallMap at Book+0xa8/+0xc8,
/// first key unsigned_abs), optionally converted through a GOT call. The real function is
/// internal, so LLVM ArgumentPromotion drops its sret (no rax return); modelled as a private
/// fn called directly from drive(). The AtomicUsize asset load only stops ArgumentPromotion
/// from turning the x pointer into a value (modelling device, not a source claim).
/// large_next stands for the out-of-line btree Iter::next 0x37c5dd0.
pub mod bbo {
    use core::num::{NonZeroI64, NonZeroU64};
    use crate::SmallMap;

    #[repr(C)]
    pub struct Level(pub [u64; 16]);
    #[repr(C)]
    pub struct Bk { pub _a: [u64; 21], pub bids: SmallMap<NonZeroI64, Level>, pub asks: SmallMap<NonZeroI64, Level>, pub _b: [u64; 7] }
    #[repr(C)]
    pub struct Asset { pub _a: [u64; 10], pub books: Vec<usize>, pub _b: [u64; 30] }
    #[repr(C)]
    pub struct Assets { pub _a: [u64; 3], pub v: Vec<Asset> }
    #[repr(C)]
    pub struct X { pub _a: [u64; 3], pub asset: core::sync::atomic::AtomicUsize }
    pub struct Cv(pub u64);
    #[repr(C)]
    pub struct Env<'a> { pub assets: &'a Assets, pub books: &'a Vec<Bk>, pub only: &'a Option<usize>, pub cv: &'a Cv }

    #[derive(Clone, Copy)]
    #[repr(u8)]
    pub enum E { NotSingle, B, C }

    pub enum Iter<'a, K, V> {
        Large(std::collections::btree_map::Iter<'a, K, V>),
        Small(std::collections::vec_deque::Iter<'a, (K, V)>),
    }
    impl<'a, V> Iterator for Iter<'a, NonZeroI64, V> {
        type Item = NonZeroU64;
        fn next(&mut self) -> Option<NonZeroU64> {
            match self {
                Iter::Large(it) => large_next(it),
                Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
            }
            .map(|(k, _)| k.unsigned_abs())
        }
    }
    #[inline(never)]
    pub fn large_next<'a, K, V>(it: &mut std::collections::btree_map::Iter<'a, K, V>) -> Option<(&'a K, &'a V)> { it.next() }
    impl<K, V> SmallMap<K, V> {
        pub fn iter(&self) -> Iter<'_, K, V> {
            match self {
                SmallMap::Small(d) => Iter::Small(d.iter()),
                SmallMap::Large(m) => Iter::Large(m.iter()),
            }
        }
    }

    #[repr(C)]
    pub struct ConvOut { pub code: E, pub px: Option<NonZeroU64>, pub extra: u64 }

    unsafe extern "Rust" {
        #[link_name = "ob_bbo_conv_ext"]
        safe fn conv(cv: &Cv, book: usize, px: NonZeroU64, assets: &Assets) -> ConvOut;
    }

    #[inline]
    fn best(m: &SmallMap<NonZeroI64, Level>) -> Option<NonZeroU64> {
        m.iter().map(|p| p).next()
    }

    #[inline(never)]
    fn ob_bbo_t469f430(env: &Env, flag: bool, x: &X) -> Result<(Option<NonZeroU64>, Option<NonZeroU64>), E> {
        let a = env.assets.v.get(x.asset.load(core::sync::atomic::Ordering::Relaxed)).unwrap();
        let [b] = a.books[..] else { return Err(E::NotSingle) };
        let book = &env.books[b];
        let bid = best(&book.bids);
        let ask = best(&book.asks);
        if env.only.map_or(flag, |v| v != b) {
            let nb = bid.map(|p| { let r = conv(env.cv, b, p, env.assets); r.px.ok_or(r.code) }).transpose();
            let na = ask.map(|p| { let r = conv(env.cv, b, p, env.assets); r.px.ok_or(r.code) }).transpose();
            match (nb, na) {
                (Ok(nb), Ok(na)) => Ok((na, nb)),
                (Err(e), _) | (_, Err(e)) => Err(e),
            }
        } else {
            Ok((bid, ask))
        }
    }

    pub fn drive(env: &Env, flag: bool, x: &X) { let r = ob_bbo_t469f430(env, flag, x); core::hint::black_box(&r); }
}

/// Near miss for 0x46a6370 (1260 B, book/mod.rs): average fill price of one book side for a notional
/// budget. Walks the side's SmallMap levels in key order (btree Iter::next 0x37c5dd0 out of line),
/// sums each level's linked order sizes in the order slab (0x110-B slots, tag 2 = vacant) with the
/// qtys alert sink (GOT 0x64e4ea8 -> 0x4524e40) on overflow, forces the lazy static at 0x64f01c0
/// when a level is empty, and returns (notional + px * rest) / (filled + rest) once the budget
/// is reached. Cell fields only stop LLVM from hoisting the per-level slab and budget loads,
/// which the target reloads (modelling device, not a source claim).
pub mod vwap {
    use core::num::{NonZeroI64, NonZeroU64};
    use std::panic::Location;
    use std::sync::LazyLock;
    use crate::SmallMap;
    use crate::bbo::large_next;

    #[repr(C)]
    pub struct Level { pub head: Option<usize>, pub _r: [u64; 14] }
    #[repr(C)]
    pub struct Order { pub _a: u64, pub next: Option<usize>, pub _b: [u64; 24], pub sz: u64, pub _c: [u64; 5] }
    #[repr(C, u32)]
    pub enum Slot { A(Order), B(Order), Vacant }
    #[repr(C)]
    pub struct Bk { pub _a: [u64; 15], pub cell: core::cell::Cell<u64>, pub orders: Vec<Slot>, pub _b: [u64; 8] }
    #[repr(C)]
    pub struct Req { pub budget: u64, pub cell: core::cell::Cell<u64> }

    unsafe extern "Rust" {
        #[link_name = "ob_qty_alert_ext"]
        safe fn alert(kind: u32, loc: &'static Location<'static>);
        #[link_name = "ob_vwap_initial_ext"]
        safe fn initial() -> [u64; 3];
    }
    static FLAG: LazyLock<[u64; 3]> = LazyLock::new(|| initial());

    #[inline]
    fn sz_add(a: u64, b: u64) -> u64 {
        match a.checked_add(b) { Some(v) => v, None => { alert(0, Location::caller()); a.saturating_add(b) } }
    }
    #[inline]
    fn ntl_add(a: u64, b: u64) -> u64 {
        match a.checked_add(b) { Some(v) => v, None => { alert(0, Location::caller()); a.saturating_add(b) } }
    }
    #[inline]
    fn cmp_add(a: u64, b: u64) -> u64 {
        match a.checked_add(b) { Some(v) => v, None => { alert(0, Location::caller()); a.saturating_add(b) } }
    }
    #[inline]
    fn cmp_sub(a: u64, b: u64) -> u64 {
        match a.checked_sub(b) { Some(v) => v, None => { alert(0, Location::caller()); a.saturating_sub(b) } }
    }

    pub enum Iter<'a, K2, V> {
        Large(std::collections::btree_map::Iter<'a, K2, V>),
        Small(std::collections::vec_deque::Iter<'a, (K2, V)>),
    }
    impl<'a, V> Iterator for Iter<'a, NonZeroI64, V> {
        type Item = (&'a NonZeroI64, &'a V);
        fn next(&mut self) -> Option<(&'a NonZeroI64, &'a V)> {
            match self {
                Iter::Large(it) => large_next(it),
                Iter::Small(it) => it.next().map(|(k, v)| (k, v)),
            }
        }
    }
    fn iter<V>(m: &SmallMap<NonZeroI64, V>) -> Iter<'_, NonZeroI64, V> {
        match m {
            SmallMap::Small(d) => Iter::Small(d.iter()),
            SmallMap::Large(m) => Iter::Large(m.iter()),
        }
    }

    #[inline]
    fn level_sz(orders: &[Slot], lvl: &Level) -> Option<u64> {
        let mut sz = 0;
        let mut cur = lvl.head;
        while let Some(i) = cur {
            let Some(Slot::A(o) | Slot::B(o)) = orders.get(i) else { break };
            cur = o.next;
            sz = sz_add(sz, o.sz);
        }
        if sz == 0 {
            LazyLock::force(&FLAG);
            return None;
        }
        Some(sz)
    }

    #[inline]
    fn mul_ntl(px: u64, sz: u64) -> Option<u64> {
        let (n, o) = px.overflowing_mul(sz);
        if o | (n >= i64::MAX as u64) { None } else { Some(n) }
    }
    pub fn ob_vwap_t46a6370(book: &Bk, req: &Req, levels: &SmallMap<NonZeroI64, Level>) -> Option<NonZeroU64> {
        let mut ntl = 0u64;
        let mut filled = 0u64;
        for (k, lvl) in iter(levels) {
            let px = k.unsigned_abs();
            let sz = level_sz(&book.orders[..], lvl)?;
            let n = mul_ntl(px.get(), sz)?;
            if cmp_add(ntl, n) >= req.budget {
                let q = cmp_sub(req.budget, ntl) / px;
                let v = mul_ntl(px.get(), q)?;
                let a = ntl_add(ntl, v);
                let b = sz_add(q, filled);
                let q = a.checked_div(b)?;
                if q == 0 { return None; }
                return NonZeroU64::new(q);
            }
            ntl = ntl_add(ntl, n);
            filled = sz_add(filled, sz);
        }
        None
    }
}

/// Copy of the first order resting on the opposite side of one book (l1/src/book/book/mod.rs
/// 1148-1149), twin FDEs 0x22eea60 / 0x22eef90 and their callers 0x22f5f50 / 0x22f5ff0. The order
/// types follow RE-006-node115-orderbook-ws-thinlto (harness/book/src/order.rs), which matched the
/// same source in another unit (0x50bcc80 / 0x50bd240); the phantom owner parameter stands for the
/// two instantiations (own clone instances, so each copy inlines its clone as in the target).
pub mod topord {
    use core::num::NonZeroI64;
    use crate::SmallMap;
    use core::marker::PhantomData;
    /// Markers of the two instantiations (two book owners in the target; names not recovered).
    #[derive(Clone)]
    pub struct A;
    #[derive(Clone)]
    pub struct B;

    #[derive(Clone)]
    pub struct Linked<M> { pub w18: u64, pub user: [u8; 20], pub legs: Vec<[u64; 4]>, pub m: PhantomData<M> }
    #[derive(Clone)]
    pub struct Links<M> { pub children: Vec<u64>, pub w10: Option<u64>, pub w20: Option<u64>, pub m: PhantomData<M> }
    #[derive(Clone, Copy, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Side { A = 0, B = 1 }
    #[repr(C)]
    pub struct Terms<M> {
        pub w00: Option<u64>, pub links: Links<M>, pub w48: Option<u64>, pub linked: Option<Linked<M>>,
        pub limit_px: i64, pub b98: u64, pub reduce_only: bool, pub cloid: Option<[u8; 16]>, pub side: Side,
    }
    impl<M: Clone> Clone for Terms<M> {
        #[inline]
        fn clone(&self) -> Self {
            Terms {
                b98: self.b98.clone(), w00: self.w00.clone(), reduce_only: self.reduce_only.clone(),
                links: self.links.clone(), cloid: self.cloid.clone(), w48: self.w48.clone(),
                linked: self.linked.clone(), side: self.side.clone(), limit_px: self.limit_px.clone(),
            }
        }
    }
    #[derive(Clone, Copy)]
    pub struct User(pub [u8; 20]);
    #[derive(Clone)]
    pub struct BookOrder<M> {
        pub prev: Option<usize>, pub next: Option<usize>, pub bec: bool, pub sz: u64, pub wc8: u64,
        pub priority: Option<u32>, pub user: User, pub bed: bool, pub terms: Terms<M>, pub oid: u64,
    }
    const _: [(); 0x110] = [(); std::mem::size_of::<BookOrder<A>>()];
    pub enum Entry<T> { Occupied(T), Vacant(usize) }
    pub struct Slab<T> { pub entries: Vec<Entry<T>>, pub free: [u64; 2] }
    impl<T> Slab<T> {
        pub fn get(&self, i: usize) -> Option<&T> {
            match self.entries.get(i) { Some(Entry::Occupied(t)) => Some(t), _ => None }
        }
    }
    #[repr(C)]
    pub struct Level<M> { pub head: Option<usize>, _p: [u64; 14], m: PhantomData<M> }
    pub struct Sides<M>([SmallMap<NonZeroI64, Level<M>>; 2]);
    impl<M> Sides<M> {
        #[inline]
        pub fn get(&self, side: Side) -> &SmallMap<NonZeroI64, Level<M>> {
            match side { Side::A => &self.0[0], Side::B => &self.0[1] }
        }
    }
    #[repr(C)]
    pub struct Book<M> { _p0: [u64; 16], pub slab: Slab<BookOrder<M>>, pub sides: Sides<M>, _p1: [u64; 7] }
    const _: [(); 0x120] = [(); std::mem::size_of::<Book<A>>()];
    const _: [(); 0xa8] = [(); std::mem::offset_of!(Book<A>, sides)];
    #[inline]
    pub fn flip(s: Side) -> Side { match s { Side::A => Side::B, Side::B => Side::A } }

    pub struct Iter<'a, K, V>(Inner<'a, K, V>);
    enum Inner<'a, K, V> {
        Ring(std::collections::vec_deque::Iter<'a, (K, V)>),
        Tree(std::collections::btree_map::Iter<'a, K, V>),
    }
    fn iter<K, V>(m: &SmallMap<K, V>) -> Iter<'_, K, V> {
        Iter(match m { SmallMap::Large(t) => Inner::Tree(t.iter()), SmallMap::Small(r) => Inner::Ring(r.iter()) })
    }
    impl<'a, M> Iterator for Iter<'a, NonZeroI64, Level<M>> {
        type Item = (&'a NonZeroI64, &'a Level<M>);
        fn next(&mut self) -> Option<Self::Item> {
            match &mut self.0 { Inner::Tree(t) => large_next(t), Inner::Ring(r) => r.next().map(|(k, v)| (k, v)) }
        }
    }

    /// Placeholder for the out-of-line btree_map::Iter::next (0x2389af0 / 0x2389d90 twin
    /// callees); black_box keeps the iterator escaping, as for a callee in another codegen unit.
    #[inline(never)]
    pub fn large_next<'a, M>(it: &mut std::collections::btree_map::Iter<'a, NonZeroI64, Level<M>>) -> Option<(&'a NonZeroI64, &'a Level<M>)> {
        core::hint::black_box(it).next()
    }
    pub struct Pair<T>(pub [T; 2]);
    /// The first order of both sides.
    #[inline(always)]
    fn top_orders<M: Clone>(book: &Book<M>, first: fn(&Book<M>, Side) -> BookOrder<M>) -> Pair<BookOrder<M>> {
        let a = first(book, Side::A);
        let b = first(book, Side::B);
        Pair([a, b])
    }
    /// Copy of the first order resting on the opposite side (book/mod.rs 1148-1149).
    #[inline(always)]
    fn first_opposite<M: Clone>(book: &Book<M>, side: Side) -> BookOrder<M> {
        let (_, level) = iter(book.sides.get(flip(side))).next().unwrap();
        book.slab.get(level.head.unwrap()).unwrap().clone()
    }
    // The two instantiations (twin FDEs 0x22eea60 / 0x22eef90 with equal callees and Locations), named
    // after their target FDEs. Device (not recovered source): the baseline sse2 target_feature on the B
    // instance gives it different LLVM attributes, so MergeFunctions keeps it (and its caller) apart
    // from the identical A instance; it changes no instruction.
    #[inline(never)]
    fn ob_first_opposite_t22eea60(book: &Book<A>, side: Side) -> BookOrder<A> { first_opposite(book, side) }
    #[inline(never)]
    #[target_feature(enable = "sse2")]
    fn ob_first_opposite_t22eef90(book: &Book<B>, side: Side) -> BookOrder<B> { first_opposite(book, side) }
    #[inline(never)]
    pub fn ob_top_orders_t22f5f50(book: &Book<A>) -> Pair<BookOrder<A>> { top_orders(book, ob_first_opposite_t22eea60) }
    #[inline(never)]
    pub fn ob_top_orders_t22f5ff0(book: &Book<B>) -> Pair<BookOrder<B>> { top_orders(book, |b, s| unsafe { ob_first_opposite_t22eef90(b, s) }) }
}

/// Timed order-cancel step (0x2c6ad70; same shape in ExL 0x55f77c0 and ExM 0x55f8530, not built
/// here). Unmatched near miss, see README. Optional timing start (sampled through the GOT
/// thread-RNG helper unless forced or a cheap kind), asset resolver through the GOT (Ok = Perp or
/// Spot book index), clock read, then per book kind: oid from the selector (cloid through two
/// out-of-line maps), optional check, cancel; observer vtable call, saturating success counter.
pub mod act {
    use super::*;
    use core::hint::black_box;
    use std::time::Instant;

    #[repr(C)]
    pub struct Assets(pub [u64; 4]);

    /// Observer trait object at exchange +0x4278 (ExM); the called method is vtable slot +0x38.
    pub trait Obs {
        fn m0(&self);
        fn m1(&self);
        fn m2(&self, user: [u8; 20], flag: bool, ntl: f64, slip: Option<f64>, at: Instant);
        fn m3(&self, user: [u8; 20], r: &Result<(), L1Err>, at: Instant);
        fn on_action(&self, user: &[u8; 20], failed: bool, at: Instant);
    }

    #[derive(Clone, Copy)]
    pub enum Asset { Perp(usize), Spot(usize) }

    #[derive(Clone, Copy, Debug)]
    pub enum E { A, B }

    unsafe extern "Rust" {
        #[link_name = "ob_jem_sample"]
        fn sample(n: u32) -> bool;
        #[link_name = "ob_jem_resolve"]
        fn resolve(asset: u32, assets: &Assets, meta: &Vec<Pair>) -> Result<Asset, L1Err>;
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    /// Timing mode. The target tests the byte for non-zero (test dl,dl), which a bool argument does
    /// not give (test edx,edx); three variants is a modelling choice.
    pub enum Mode { Normal, Forced, Other }

    #[derive(Clone, Copy)]
    /// Order selector: tag byte, cloid bytes at +1, oid at +8 (24 B).
    pub enum Sel { Oid(u64), Cloid([u8; 16]) }

    #[derive(Clone, Copy)]
    pub enum Kind { K0, K1, K2, K3, K4, K5, K6, K7, K8, K9, K10, K11, K12, K13, K14, K15, K16, K17, K18, K19 }

    #[repr(C)]
    pub struct UMap(pub [u64; 4]);
    #[repr(C)]
    pub struct CMap(pub [u64; 4]);
    #[repr(C)]
    pub struct Ent { _p: [u64; 7], pub cloids: CMap }
    #[repr(C)]
    pub struct PBook { _p: [u64; 7], pub users: UMap }

    impl UMap {
        #[inline(never)]
        pub fn get(&self, mut k: [u8; 20]) -> Option<&Ent> {
            black_box((self, &mut k));
            black_box(None)
        }
    }
    impl CMap {
        #[inline(never)]
        pub fn get(&self, k: &[u8; 16]) -> Option<&u64> {
            black_box((self, k));
            black_box(None)
        }
    }

    pub trait Bk {
        fn get(ex: &ExM, i: usize) -> &Self;
        fn users(&self) -> &UMap;
        fn check(&self, user: [u8; 20], oid: u64) -> Result<(), E>;
        fn cancel(ex: &ExM, idx: usize, oid: u64, user: [u8; 20], why: u8) -> Result<(), L1Err>;
    }

    impl Bk for PBook {
        fn get(ex: &ExM, i: usize) -> &Self { perp_book(i, ex) }
        fn users(&self) -> &UMap { &self.users }
        #[inline(never)]
        fn check(&self, mut user: [u8; 20], oid: u64) -> Result<(), E> {
            black_box((self, &mut user, oid));
            black_box(Ok(()))
        }
        #[inline(never)]
        fn cancel(ex: &ExM, idx: usize, oid: u64, mut user: [u8; 20], why: u8) -> Result<(), L1Err> {
            if unsafe { SCRIBBLE } {
                black_box(&mut user);
            }
            black_box((ex, idx, oid, user[0] ^ user[19], why));
            black_box(Ok(()))
        }
    }
    impl Bk for Book {
        fn get(ex: &ExM, i: usize) -> &Self { &ex.spot_books[i] }
        fn users(&self) -> &UMap { &self.users }
        #[inline(never)]
        fn check(&self, mut user: [u8; 20], oid: u64) -> Result<(), E> {
            black_box((self, &mut user, oid, 1u8));
            black_box(Ok(()))
        }
        #[inline(never)]
        fn cancel(ex: &ExM, idx: usize, oid: u64, mut user: [u8; 20], why: u8) -> Result<(), L1Err> {
            black_box((ex, idx, oid, &mut user, why, 1u8));
            black_box(Ok(()))
        }
    }

    /// Modelling device (not recovered source). In the target the perp cancel 0x2c31910 receives the
    /// caller key itself (no copy), yet the shared 0xc9 error block reloads the result tag. That
    /// needs the key copy to survive post-link GVN and be removed afterwards by MemCpyOpt, i.e. the
    /// callee is provably read-only only after the link (as for a callee in another codegen unit).
    /// Here the pre-link compile sees a possible write (SCRIBBLE has a pub writer); ThinLTO drops the
    /// unreferenced writer, SCRIBBLE folds to false and the callee becomes read-only post-link.
    static mut SCRIBBLE: bool = false;

    /// Only writer of SCRIBBLE; unreferenced, so ThinLTO drops it.
    #[inline(never)]
    pub fn arm_scribble() {
        unsafe { SCRIBBLE = true }
    }

    #[inline(never)]
    pub fn perp_book(i: usize, ex: &ExM) -> &PBook {
        unsafe { &*black_box((ex as *const ExM).cast::<PBook>().wrapping_add(i)) }
    }

    fn validate<B: Bk>(ex: &ExM, idx: usize, user: [u8; 20], sel: Sel, check: bool) -> Result<u64, E> {
        let b = B::get(ex, idx);
        let oid = match sel {
            Sel::Oid(o) => o,
            Sel::Cloid(c) => *b.users().get(user).and_then(|e| e.cloids.get(&c)).ok_or(E::A)?,
        };
        if check {
            b.check(user, oid)?;
        }
        Ok(oid)
    }

    fn on_book<B: Bk>(ex: &ExM, idx: usize, user: [u8; 20], asset: u32, sel: Sel, check: bool) -> Result<(), L1Err> {
        let oid = validate::<B>(ex, idx, user, sel, check).map_err(|e| L1Err::Oid(e, asset))?;
        B::cancel(ex, idx, oid, user, 2)
    }

    impl ExM {
        #[inline(never)]
        pub fn ob_timed_dup_2c6ad70<F: FnOnce(&Self) -> Result<(), L1Err>>(&self, force: Mode, kind: Kind, f: F) -> Result<(), L1Err> {
            let timed = if force != Mode::Normal || matches!(kind, Kind::K0 | Kind::K2 | Kind::K3 | Kind::K4 | Kind::K12 | Kind::K14) { unsafe { sample(50) } } else { true };
            let start = if timed {
                Some(Instant::now())
            } else {
                None
            };
            let r = f(self);
            if let Some(s) = start {
                let _ = s.elapsed();
            }
            r
        }
    }

    /// Caller of the closure instance; the closure copies its captured references to locals before
    /// dereferencing them (the target loads all four env words first).
    pub fn cancel_drive(ex: &ExM, force: Mode, kind: Kind, user: &[u8; 20], asset: &u32, sel: &Sel, check: &bool) -> Result<(), L1Err> {
        ex.ob_timed_dup_2c6ad70(force, kind, move |ex| {
            let (user, asset, sel, check) = (user, asset, sel, check);
            let user = *user;
            let asset = *asset;
            let sel = *sel;
            let check = *check;
            let a = unsafe { resolve(asset, &ex.assets, &ex.meta) }?;
            let now = Instant::now();
            let r = match a {
                Asset::Perp(i) => on_book::<PBook>(ex, i, user, asset, sel, check),
                Asset::Spot(i) => {
                    if ex.spot_off {
                        return Err(L1Err::SpotOff);
                    }
                    on_book::<Book>(ex, i, user, asset, sel, check)
                }
            };
            let failed = r.is_err();
            if let Some(o) = &ex.observer {
                o.on_action(&user, failed, now);
            }
            if !failed {
                ex.count.set(ex.count.get().saturating_add(1));
            }
            r
        })
    }

    /// Modelling device: a second user of the L1Err drop glue. Node 115 calls drop_in_place::<L1Err>
    /// (0x2c94f00) from many functions, so it stays out of line and the Result drop in the cleanup
    /// pads inlines to a tag test; with a single user LLVM folds it into the Result drop instead.
    #[inline(never)]
    pub fn drop_err(e: L1Err) {
        drop(e)
    }
}

/// Timed order placement (0x2c6b3b0; ExL/ExM copies 0x55f8b70 / 0x55f9290 not built here).
/// Unmatched near miss, see README. Sampled timing start (GOT helper, always called here), field
/// reads from the closure environment, clock read, saturating placed counter (+0xb60), listed-asset
/// check (map at books+0x4f0; when absent, the pair at meta[asset] must have a non-zero quote, else
/// L1Err 0x66 with the asset), placement call (0x22e7ad0); on success a saturating accepted counter
/// (+0xb68) and observer slot +0x28 with the notional / 1e8 (unwrap at impl_trading.rs:401:86) and
/// the slippage of the book midpoint against the order price; on error observer slot +0x30.
/// Field names are inferences from use, not recovered names.
pub mod plc {
    use super::*;
    use core::hint::black_box;
    use core::num::NonZeroU64;
    use std::time::Instant;

    /// Book quote state at spot Book +0xa8 (argument of 0x22f6860).
    #[repr(C)]
    pub struct Quotes(pub [u64; 4]);

    /// Order part of the closure environment (0x48 B, moved whole into the placement call).
    #[repr(C)]
    pub struct Order { pub qty: Option<u64>, pub _a: [u64; 2], pub px: u64, pub asset: usize, pub flag: bool, pub _b: [u8; 0x17] }

    /// 0x48-byte element of the first vector moved into the placement source.
    pub struct Fill(pub [u64; 9]);
    /// 0x38-byte value moved into the placement source; its first field is an optional vector of
    /// 32-byte elements (dropped when the capacity word is neither 0 nor the None niche).
    #[repr(C)]
    pub struct X { pub v: Option<Vec<[u64; 4]>>, pub z: [u64; 4] }

    /// Placement source (0x60 B); the drop tests the vector capacity sign, so it has at least two
    /// niche variants besides Place.
    pub enum Src { Place { v: Vec<Fill>, x: X, a: u64, b: u64 }, Other, Other2 }

    /// Result of 0x22f6860 (sret; best bid and ask words read).
    pub struct Bbo { pub bid: Option<NonZeroU64>, pub ask: Option<NonZeroU64>, pub _n: u64 }

    /// Placeholder for the placement call (target 0x22e7ad0).
    #[inline(never)]
    pub fn place(o: Order, mut user: [u8; 20], s: Src, ex: &ExM) -> Result<(), L1Err> {
        black_box((&o, &mut user, &s, ex));
        black_box(Ok(()))
    }

    /// Placeholder for the book quote read (target 0x22f6860).
    #[inline(never)]
    pub fn bbo(q: &Quotes) -> Bbo {
        black_box(q);
        black_box(Bbo { bid: None, ask: None, _n: 0 })
    }

    /// Placeholder for the out-of-line VecDeque binary search (target 0x455be80).
    #[inline(never)]
    pub fn dq_search(d: &std::collections::VecDeque<(u64, [u64; 4])>, k: &u64) -> Result<usize, usize> {
        black_box((d, k));
        black_box(Ok(0))
    }

    /// BTreeMap internals as seen by the inlined contains_key (root, height, length).
    pub struct BTree { pub root: Option<core::ptr::NonNull<u8>>, pub height: usize, pub len: usize }

    /// search_tree result: Found(handle) = 0, GoDown(handle) = 1.
    pub enum Search { Found(usize, usize, usize), GoDown(usize, usize, usize) }

    /// Placeholder for the out-of-line alloc btree search_tree instance (target 0x35bd800).
    #[inline(never)]
    pub fn search(node: core::ptr::NonNull<u8>, height: usize, k: &u64) -> Search {
        black_box((node, height, k));
        black_box(Search::GoDown(0, 0, 0))
    }

    /// Listed-asset map at exchange books+0x4f0: sorted VecDeque while small, BTreeMap when large.
    pub enum AssetSet { Small(std::collections::VecDeque<(u64, [u64; 4])>), Large(BTree) }

    impl AssetSet {
        #[inline]
        pub fn contains_key(&self, k: &u64) -> bool {
            match self {
                AssetSet::Small(d) => dq_search(d, k).is_ok(),
                AssetSet::Large(m) => match m.root {
                    None => false,
                    Some(r) => matches!(search(r, m.height, k), Search::Found(..)),
                },
            }
        }
    }

    unsafe extern "Rust" {
        #[link_name = "ob_jem_sample"]
        fn sample(n: u32) -> bool;
    }

    impl ExM {
        /// Timing wrapper of this instance: the node copy takes no mode or kind arguments and always
        /// samples (modelled as its own function; the 0x2c6ad70 wrapper takes both).
        #[inline(never)]
        pub fn ob_timed_t2c6b3b0<F: FnOnce(&Self) -> Result<(), L1Err>>(&self, f: F) -> Result<(), L1Err> {
            let timed = unsafe { sample(50) };
            let start = if timed { Some(Instant::now()) } else { None };
            let r = f(self);
            if let Some(s) = start {
                let _ = s.elapsed();
            }
            r
        }
    }

    pub fn place_drive(ex: &ExM, order: Order, v: Vec<Fill>, x: X, pb: &u64, pa: &u64, user: &[u8; 20]) -> Result<(), L1Err> {
        ex.ob_timed_t2c6b3b0(move |ex| {
            let (order, v, x, pb, pa, user) = (order, v, x, pb, pa, user);
            let qty = order.qty;
            let px = order.px;
            let asset = order.asset;
            let flag = order.flag;
            let now = Instant::now();
            ex.placed.set(ex.placed.get().saturating_add(1));
            let src = Src::Place { b: *pb, v, x, a: *pa };
            if !ex.listed.contains_key(&(asset as u64)) && ex.meta[asset].quote == 0 {
                return Err(L1Err::NotListed(asset));
            }
            let r = place(order, *user, src, ex);
            if r.is_ok() {
                ex.accepted.set(ex.accepted.get().saturating_add(1));
                if let Some(o) = &ex.observer {
                    let ntl = qty.unwrap_or(0).checked_mul(px).and_then(|n| if n >= i64::MAX as u64 { None } else { Some(n) }).unwrap();
                    let q = bbo(&ex.spot_books[asset].quotes);
                    let mid = q.bid.zip(q.ask).and_then(|(b, a)| NonZeroU64::new((b.get() & a.get()).wrapping_add((b.get() ^ a.get()) >> 1)));
                    let slip = mid.map(|m| m.get() as f64 / px as f64 - 1.0);
                    o.m2(*user, flag, ntl as i64 as f64 / 1e8, slip, now);
                }
            } else if let Some(o) = &ex.observer {
                o.m3(*user, &r, now);
            }
            r
        })
    }
}

pub static KEEP: (
    fn(&ExL, usize, &[u8; 20], bool) -> Result<(), L1Err>,
    fn(&ExM, usize, &[u8; 20], bool) -> Result<(), L1Err>,
    fn(&ExM, usize, &[u8; 20], bool) -> Result<(), L1Err>,
    fn(&mut ExL, u64) -> Result<(), L1Err>,
    fn(&mut ExM, u64) -> Result<(), L1Err>,
    fn(&mut ExM, u64) -> Result<(), L1Err>,
    fn(&pxctx::Cx, usize, &Vec<pxctx::Bk>) -> pxctx::Out,
    fn(&pxctx::Cx, usize, &Vec<pxctx::Bk>) -> u64,
    fn(&pxctx::Cx, usize, &Vec<pxctx::Bk>) -> u64,
    for<'a> fn(&'a [usize], &'a Vec<Book>) -> Vec<(usize, &'a Book)>,
    fn(&mut sweep::Env, usize, u64) -> bool,
    fn(&mut sweep::Lists, &sweep::Sx, &Option<&Vec<sweep::Bk>>),
    fn(&mut ordnew::Out, ordnew::Args),
    fn(&bbo::Env, bool, &bbo::X),
    fn(&vwap::Bk, &vwap::Req, &SmallMap<core::num::NonZeroI64, vwap::Level>) -> Option<core::num::NonZeroU64>,
    fn(&topord::Book<topord::A>) -> topord::Pair<topord::BookOrder<topord::A>>,
    fn(&topord::Book<topord::B>) -> topord::Pair<topord::BookOrder<topord::B>>,
    fn(&ExM, act::Mode, act::Kind, &[u8; 20], &u32, &act::Sel, &bool) -> Result<(), L1Err>,
    fn(L1Err),
    fn(&ExM, plc::Order, Vec<plc::Fill>, plc::X, &u64, &u64, &[u8; 20]) -> Result<(), L1Err>,
) = (
    ExL::ob_cancel_user_books_t55c7b00,
    ExM::ob_cancel_user_books_t55c7e10,
    ExM::ob_cancel_user_books_t2c55040,
    ExL::ob_quote_off_t55c49c0,
    ExM::ob_quote_off_t55c46c0,
    ExM::ob_quote_off_t2c53550,
    pxctx::ob_ctx_px_t3c11b90,
    pxctx::ob_ctx_lv_t3c11570,
    pxctx::ob_ctx_mid_t3c11290,
    bookrefs::book_refs,
    sweep::ob_sweep_t3d987f0,
    sweep::ob_sweep_all_t366ce20,
    ordnew::ob_ordnew_t2415580,
    bbo::drive,
    vwap::ob_vwap_t46a6370,
    topord::ob_top_orders_t22f5f50,
    topord::ob_top_orders_t22f5ff0,
    act::cancel_drive,
    act::drop_err,
    plc::place_drive,
);
