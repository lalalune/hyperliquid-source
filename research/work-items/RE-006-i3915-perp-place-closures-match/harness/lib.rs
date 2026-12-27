//! The six perp order placement closures of node #115 (panic location `l1/src/books.rs:19:47`).
//! Every `mod` is its own codegen unit. Based on `lib_pie.rs` of RE-006-node115-orderbook-perp-place-closures.
//! Names are inferred; offsets, tags and constants are observed.
#![forbid(unsafe_code)]
#![allow(dead_code)]

/// Node error envelope: 0x70 bytes, 16-aligned, `u16` tag. Only the tags used here are modelled.
pub mod err {
    use crate::place::Reject;

    #[repr(u16)]
    pub enum L1Err {
        Pad([u128; 6]) = 0,
        Msg1(String) = 1,
        List2(Vec<String>) = 2,
        Dyn3(Box<dyn core::any::Any + Send>) = 3,
        Msg4(String) = 4,
        List5(Vec<String>) = 5,
        Dyn6(Box<dyn core::any::Any + Send>) = 6,
        Msg7(String) = 7,
        List8(Vec<String>) = 8,
        Dyn9(Box<dyn core::any::Any + Send>) = 9,
        Msg10(String) = 10,
        List11(Vec<String>) = 11,
        Dyn12(Box<dyn core::any::Any + Send>) = 12,
        /// Book rejection with the wire asset id.
        Order(u32, Reject) = 0xc8,
        UnknownPdi = 0x156,
        Last = 0x1a1,
    }

    /// The same error without 16-byte alignment, as the book operations return it. The size is that
    /// of `L1Err`: with 0x60 bytes the outer result would keep its discriminant in a niche.
    #[repr(u16)]
    pub enum BookErr {
        Pad([u64; 13]) = 0,
        Msg1(String) = 1,
        List2(Vec<String>) = 2,
        Dyn3(Box<dyn core::any::Any + Send>) = 3,
        Order(u32, Reject) = 0xc8,
        UnknownPdi = 0x156,
        Last = 0x1a1,
    }

    /// Not `#[inline]`: thin LTO brings it into the closures. Expanded earlier, the copy of the
    /// rejection loses its 16-byte alignment.
    impl From<L1Err> for BookErr {
        fn from(e: L1Err) -> BookErr {
            match e {
                L1Err::Order(asset, why) => BookErr::Order(asset, why),
                _ => BookErr::Last,
            }
        }
    }

    /// A second owner of the error in this unit, as in the node: with one owner the drop of `L1Err` is
    /// expanded into `from`, which is then too large to be imported.
    pub fn is_order(e: L1Err) -> bool {
        matches!(e, L1Err::Order(..))
    }

    impl core::fmt::Debug for L1Err {
        #[inline(never)]
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("L1Err")
        }
    }
}

pub mod ex {
    use core::cell::Cell;

    /// `Book` (0x120 B).
    #[repr(C)]
    pub struct Book(pub [u64; 0x120 / 8]);

    /// Per-dex book set (0x200 B).
    #[repr(C)]
    pub struct PerpDex {
        pub books: Vec<Book>,
        _pad: [u8; 0x200 - 24],
    }

    pub trait HasDepth {
        fn depth(&self) -> &Cell<u64>;
    }

    macro_rules! exchange {
        ($t:ident, $off:expr) => {
            #[repr(C)]
            pub struct $t {
                _p0: [u8; 0x58],
                /// Saturating nesting counter around book operations.
                pub depth: Cell<u64>,
                _p1: [u8; $off - 0x60],
                pub perp_dexes: Vec<PerpDex>,
            }
            impl HasDepth for $t {
                #[inline]
                fn depth(&self) -> &Cell<u64> {
                    &self.depth
                }
            }
        };
    }
    exchange!(ExM, 0x3ac0);
    exchange!(ExL, 0x4630);
}

pub mod place {
    use crate::err::{BookErr, L1Err};
    use crate::ex::{Book, ExL, ExM, PerpDex};
    use core::hint::black_box;
    use ob_stubs::{Scratch, Pending, UnwindDrop};
    use std::collections::{BTreeMap, VecDeque};

    /// Order words (0x48 B, plain data), passed by value. The leading word tag gives the type the
    /// largest niche of the captures, which places it first in the closure environment.
    #[derive(Clone, Copy)]
    pub struct OrderWords(pub Option<u64>, pub [u64; 7]);
    const _: [(); 0x48] = [(); core::mem::size_of::<OrderWords>()];

    /// Second by-value argument (0x60 B). Its drop glue (0x2c83470) frees a vector of 0x48-byte and an
    /// optional vector of 0x20-byte plain elements in one variant and nothing in the others, so it
    /// cannot unwind.
    pub enum Lists {
        Lists((Vec<[u64; 9]>, Option<Vec<[u64; 4]>>)),
        Empty,
        Word(u64),
    }
    pub struct OrderExtra(pub Lists, pub [u64; 6]);
    const _: [(); 0x60] = [(); core::mem::size_of::<OrderExtra>()];

    /// Book rejection (32 B); the drop glue 0x2c8ff30 frees a byte buffer in one variant.
    pub enum Why {
        Text(String),
        Code(u64),
        Plain,
    }
    pub struct Reject {
        pub why: Option<Why>,
        pub word: u64,
    }
    const _: [(); 0x20] = [(); core::mem::size_of::<Reject>()];

    /// Small map: sorted ring of 0x30-byte entries, or a tree selected by the capacity niche.
    pub enum SmallMap {
        Small(VecDeque<[u64; 6]>),
        Large(BTreeMap<u64, Vec<u64>>),
    }

    /// Successful placement (0x58 B), per the drop glue 0x2c85af0: a vector of 0x278-byte records, a
    /// small map and four plain words.
    #[repr(C)]
    pub struct Placed {
        pub records: Vec<Record>,
        pub map: SmallMap,
        pub words: [u64; 4],
    }
    pub struct Record(pub [u64; 78], pub UnwindDrop);
    const _: [(); 0x278] = [(); core::mem::size_of::<Record>()];
    const _: [(); 0x58] = [(); core::mem::size_of::<Result<Placed, Reject>>()];
    const _: [(); 0x70] = [(); core::mem::size_of::<Res>()];

    /// Global perp index to wire asset id: the first dex unchanged, later dexes offset by 100,000,
    /// `u32::MAX` if the id does not fit below 100,000,000.
    ///
    /// The one weighted test (`checked_add`) and the plain tests merge into `asset <= 99_899_999` with
    /// branch weights 6004:2000. That weight puts the addition behind `ret`, before the panics.
    #[inline]
    pub fn wire_asset(a: usize) -> u32 {
        if a / 10_000 == 0 {
            return a as u32;
        }
        let Ok(x) = u32::try_from(a) else { return u32::MAX };
        let Some(y) = x.checked_add(100_000) else { return u32::MAX };
        if !(100_000..100_000_000).contains(&y) {
            return u32::MAX;
        }
        if y >= 100_000_000 {
            return u32::MAX;
        }
        y
    }

    pub trait Depth {
        fn depth_cell(&self) -> &core::cell::Cell<u64>;
    }
    impl Depth for ExM {
        fn depth_cell(&self) -> &core::cell::Cell<u64> {
            &self.depth
        }
    }
    impl Depth for ExL {
        fn depth_cell(&self) -> &core::cell::Cell<u64> {
            &self.depth
        }
    }
    #[inline]
    pub fn counted<X: Depth, R, F: FnOnce(&X) -> R>(ex: &X, f: F) -> R {
        let d = ex.depth_cell();
        d.set(d.get().saturating_add(1));
        let r = f(ex);
        d.set(d.get().saturating_sub(1));
        r
    }
    pub type Res = Result<Placed, BookErr>;
    /// Answer of a book operation: 16-aligned, the tag of `Res` in place.
    pub enum Reply {
        Perp(Res),
        Other([u128; 5]),
    }
    pub trait Lift: Sized {
        fn lift(r: Res) -> Self;
    }
    impl Lift for Reply {
        #[inline]
        fn lift(r: Res) -> Self {
            Reply::Perp(r)
        }
    }
    impl Lift for Nested {
        #[inline]
        fn lift(r: Res) -> Self {
            Ok(Reply::Perp(r))
        }
    }

    pub struct Args<'a> {
        pub words: OrderWords,
        pub extra: OrderExtra,
        pub asset: &'a usize,
        pub user: &'a [u8; 20],
    }

    pub struct PCursor<'a, X> {
        pub pending: Vec<Pending>,
        pub book: &'a Book,
        pub ex: &'a X,
    }

    /// Outer result of the 944-byte form: the callers build its `Err` case as a 16-byte
    /// discriminant of 1 followed by an error at +0x10 (0x2c3a1d7).
    pub type Nested = Result<Reply, L1Err>;
    const _: [(); 0x80] = [(); core::mem::size_of::<Nested>()];

    macro_rules! place_plain {
        ($m:ident, $ex:ident, $name:ident) => {
            pub mod $m {
                use super::*;

                #[inline(always)]
                fn cursor(ex: &$ex, asset: usize) -> PCursor<'_, $ex> {
                    let dex: &PerpDex = ex
                        .perp_dexes
                        .get(asset / 10_000)
                        .ok_or(L1Err::UnknownPdi)
                        .unwrap();
                    let local = asset % 10_000;
                    let scratch: Vec<Scratch> = Vec::new();
                    let book = dex.books.get(local).unwrap();
                    let c = PCursor {
                        pending: Vec::new(),
                        book,
                        ex,
                    };
                    drop(scratch);
                    c
                }

                /// Book insert placeholder.
                #[inline(never)]
                pub fn insert(
                    b: &Book,
                    mut w: OrderWords,
                    mut user: [u8; 20],
                    mut x: OrderExtra,
                    ex: &$ex,
                    ev: &mut Vec<Pending>,
                ) -> Result<Placed, Reject> {
                    if black_box(w.1[0]) == 0xff {
                        panic!("insert");
                    }
                    // The target callee owns and may write its by-value arguments.
                    w.1[1] = black_box(1);
                    user[0] = black_box(1);
                    x = black_box(x);
                    black_box((b, &mut w, &mut user, &mut x, ex, ev));
                    black_box(Err(Reject { why: Some(Why::Plain), word: 0 }))
                }

                /// Pending-event flush placeholder.
                #[inline(never)]
                pub fn flush(ev: Vec<Pending>, dex: usize, ex: &$ex) {
                    if black_box(dex) == 0xff {
                        panic!("flush");
                    }
                    black_box((ev, ex));
                }

                #[inline(always)]
                fn finish(ev: Vec<Pending>, asset: usize, ex: &$ex) {
                    flush(ev, asset / 10_000, ex)
                }

                /// Depth-counted book operation returning the result itself.
                #[inline(never)]
                fn $name<F: FnOnce(&$ex) -> Res>(
                    f: F,
                    ex: &$ex,
                ) -> Reply {
                    fn go<T: Lift, F: FnOnce(&$ex) -> Res>(f: F, ex: &$ex) -> T {
                        counted(ex, move |ex| T::lift(f(ex)))
                    }
                    go::<Reply, F>(f, ex)
                }

                /// Closure body shared by both wrappers: open the book cursor, insert, flush the
                /// pending events under the dex index, then attach the wire asset id to a rejection.
                macro_rules! body {
                    ($words:ident, $extra:ident, $asset:ident, $user:ident) => {
                        move |ex: &$ex| {
                            let PCursor {
                                mut pending,
                                book,
                                ex: exr,
                            } = cursor(ex, *$asset);
                            let r = insert(book, $words, *$user, $extra, exr, &mut pending);
                            let a = *$asset;
                            finish(pending, a, ex);
                            r.map_err(|e| L1Err::Order(wire_asset(*$asset), e).into())
                        }
                    };
                }

                /// Local caller: keeps the closure wrapper internal and out of line.
                #[inline(never)]
                pub fn drive(args: Vec<Args>, ex: &$ex, sink: &mut Vec<Nested>) {
                    for Args {
                        words,
                        extra,
                        asset,
                        user,
                    } in args
                    {
                        sink.push(Ok($name(body!(words, extra, asset, user), ex)));
                    }
                }
            }
        };
    }

    macro_rules! place_nested {
        ($m:ident, $ex:ident, $name:ident) => {
            pub mod $m {
                use super::*;

                #[inline(always)]
                fn cursor(ex: &$ex, asset: usize) -> PCursor<'_, $ex> {
                    let dex: &PerpDex = ex
                        .perp_dexes
                        .get(asset / 10_000)
                        .ok_or(L1Err::UnknownPdi)
                        .unwrap();
                    let local = asset % 10_000;
                    let scratch: Vec<Scratch> = Vec::new();
                    let book = dex.books.get(local).unwrap();
                    let c = PCursor {
                        pending: Vec::new(),
                        book,
                        ex,
                    };
                    drop(scratch);
                    c
                }

                /// Book insert placeholder.
                #[inline(never)]
                pub fn insert(
                    b: &Book,
                    mut w: OrderWords,
                    mut user: [u8; 20],
                    mut x: OrderExtra,
                    ex: &$ex,
                    ev: &mut Vec<Pending>,
                ) -> Result<Placed, Reject> {
                    if black_box(w.1[0]) == 0xff {
                        panic!("insert");
                    }
                    // The target callee owns and may write its by-value arguments.
                    w.1[1] = black_box(1);
                    user[0] = black_box(1);
                    x = black_box(x);
                    black_box((b, &mut w, &mut user, &mut x, ex, ev));
                    black_box(Err(Reject { why: Some(Why::Plain), word: 0 }))
                }

                /// Pending-event flush placeholder.
                #[inline(never)]
                pub fn flush(ev: Vec<Pending>, dex: usize, ex: &$ex) {
                    if black_box(dex) == 0xff {
                        panic!("flush");
                    }
                    black_box((ev, ex));
                }

                #[inline(always)]
                fn finish(ev: Vec<Pending>, asset: usize, ex: &$ex) {
                    flush(ev, asset / 10_000, ex)
                }

                /// Depth-counted book operation with the result nested in the caller's own `Result`.
                #[inline(never)]
                fn $name<F: FnOnce(&$ex) -> Res>(f: F, ex: &$ex) -> Nested {
                    fn go<T: Lift, F: FnOnce(&$ex) -> Res>(f: F, ex: &$ex) -> T {
                        counted(ex, move |ex| T::lift(f(ex)))
                    }
                    go::<Nested, F>(f, ex)
                }

                /// Closure body shared by both wrappers: open the book cursor, insert, flush the
                /// pending events under the dex index, then attach the wire asset id to a rejection.
                macro_rules! body {
                    ($words:ident, $extra:ident, $asset:ident, $user:ident) => {
                        move |ex: &$ex| {
                            let PCursor {
                                mut pending,
                                book,
                                ex: exr,
                            } = cursor(ex, *$asset);
                            let r = insert(book, $words, *$user, $extra, exr, &mut pending);
                            let a = *$asset;
                            finish(pending, a, ex);
                            r.map_err(|e| L1Err::Order(wire_asset(*$asset), e).into())
                        }
                    };
                }

                /// Local caller: keeps the closure wrapper internal and out of line.
                #[inline(never)]
                pub fn drive(args: Vec<Args>, ex: &$ex, sink: &mut Vec<Nested>) {
                    for Args {
                        words,
                        extra,
                        asset,
                        user,
                    } in args
                    {
                        sink.push($name(body!(words, extra, asset, user), ex));
                    }
                }
            }
        };
    }
    place_plain!(m_2c3cf30, ExM, ob_place_t2c3cf30);
    place_plain!(m_5598040, ExM, ob_place_t5598040);
    place_plain!(l_559cd60, ExL, ob_place_t559cd60);
    place_nested!(m_2c3cb80, ExM, ob_place_nested_t2c3cb80);
    place_nested!(m_559c760, ExM, ob_place_nested_t559c760);
    place_nested!(l_559d110, ExL, ob_place_nested_t559d110);
}
