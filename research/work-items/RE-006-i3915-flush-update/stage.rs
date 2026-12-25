// MIT. RE-006 #3915. Project the tag-8 journal conversion at the call boundaries.
#![allow(dead_code)]
type Key = [u8; 20];
type Pair = (u64, u64);
#[repr(C)]
#[derive(Clone)]
struct Participant<const W: usize> {
    first: u64,
    opaque: [u64; W],
    user: Key,
    tail: [u8; 20],
}
#[repr(C)]
#[derive(Clone)]
struct Fields {
    index: u64,
    price: u64,
    payload: [u8; 37],
}
#[repr(C)]
#[derive(Clone)]
struct Fill<const W: usize> {
    sides: [Participant<W>; 2],
    fields: Fields,
}
#[repr(C)]
#[derive(Clone)]
struct Meta {
    word: u64,
    before: [u8; 2],
    side: u8,
    rest: [u8; 33],
}
#[repr(C)]
pub struct Pending<const W: usize>(Fill<W>, Meta);
#[repr(C)]
pub struct Ready<const W: usize>(Fill<W>, Pair, Meta);

#[repr(C)]
pub struct State<const N: usize> {
    start: [u8; 0x80],
    spot: [u8; 16],
    spot_view: [u8; 16],
    gap: [u8; N],
    dexes: Vec<[u8; 0x510]>,
    shared: [u8; 0x3c2],
    flag: u8,
}
type High = State<{ 0x1330 - 0xa0 }>;
type Low = State<{ 0x7c0 - 0xa0 }>;
#[cfg(not(test))]
unsafe extern "Rust" {
    fn status(book: &[u8; 16], idx: u64) -> u8;
    fn adjust(
        book: &mut [u8; 16],
        flag: u8,
        side: u8,
        fill: &mut Fill<31>,
        shared: &mut [u8; 0x3c2],
    );
}
trait Venue<const W: usize> {
    fn duplicate(&self, source: &Participant<W>) -> Participant<W>;
    fn update(&mut self, change: &Fill<W>, side: u8, shared: &mut [u8; 0x3c2]);
    fn query(&self, index: u64, key: &Key) -> Pair;
    fn finish(&mut self, side: u8, fill: &mut Fill<W>);
}
#[cfg(not(test))]
macro_rules! venue {
    ($width:literal,$ty:ty,$dup:ident,$update:ident,$query:ident,$finish:ident) => {
        unsafe extern "Rust" {
            fn $dup(source: &Participant<$width>) -> Participant<$width>;
            fn $update(book: &mut $ty, change: &Fill<$width>, side: u8, shared: &mut [u8; 0x3c2]);
            fn $query(book: &$ty, index: u64, key: &Key) -> Pair;
            fn $finish(book: &mut $ty, side: u8, fill: &mut Fill<$width>);
        }
        // Static object only. These imports require the corresponding Rust ABI.
        impl Venue<$width> for $ty {
            fn duplicate(&self, p: &Participant<$width>) -> Participant<$width> {
                unsafe { $dup(p) }
            }
            fn update(&mut self, x: &Fill<$width>, s: u8, h: &mut [u8; 0x3c2]) {
                unsafe { $update(self, x, s, h) }
            }
            fn query(&self, i: u64, k: &Key) -> Pair {
                unsafe { $query(self, i, k) }
            }
            fn finish(&mut self, s: u8, f: &mut Fill<$width>) {
                unsafe { $finish(self, s, f) }
            }
        }
    };
}
#[cfg(not(test))]
venue!(
    30,
    [u8; 0x510],
    perp_copy,
    perp_update,
    perp_query,
    perp_finish
);
#[cfg(not(test))]
venue!(
    31,
    [u8; 16],
    spot_copy,
    spot_update,
    spot_query,
    spot_finish
);

#[inline(always)]
fn convert<const W: usize>(
    book: &mut impl Venue<W>,
    shared: &mut [u8; 0x3c2],
    key: Key,
    pending: Pending<W>,
) -> Ready<W> {
    let Pending(mut fill, meta) = pending;
    if fill.fields.price != 0 {
        let sides = [
            book.duplicate(&fill.sides[0]),
            book.duplicate(&fill.sides[1]),
        ];
        if sides[0].first != 2 {
            let change = Fill {
                sides,
                fields: Fields {
                    index: fill.fields.price,
                    price: fill.fields.index,
                    payload: fill.fields.payload,
                },
            };
            book.update(&change, meta.side, shared);
        }
    }
    let result = book.query(fill.fields.index, &key);
    book.finish(meta.side, &mut fill);
    Ready(fill, result, meta)
}
impl<const W: usize> Pending<W> {
    fn key(&self) -> Key {
        self.0.sides[usize::from(self.1.side != 0)].user
    }
}
#[inline(always)]
fn spot<const N: usize>(s: &mut State<N>, mut p: Pending<31>) -> Ready<31> {
    let key = p.key();
    // Tests replace both calls. The object requires compatible implementations.
    if unsafe { status(&s.spot, p.0.fields.index) } != 0 {
        unsafe { adjust(&mut s.spot, s.flag, p.1.side, &mut p.0, &mut s.shared) };
    }
    convert(&mut s.spot, &mut s.shared, key, p)
}
#[inline(always)]
fn perp<const N: usize>(s: &mut State<N>, dex: usize, p: Pending<30>) -> Ready<30> {
    convert(&mut s.dexes[dex], &mut s.shared, p.key(), p)
}
macro_rules! layouts {
    ($p:ident,$s:ident,$t:ty) => {
        #[unsafe(no_mangle)]
        pub fn $p(state: &mut $t, dex: usize, p: Pending<30>) -> Ready<30> {
            perp(state, dex, p)
        }
        #[unsafe(no_mangle)]
        pub fn $s(state: &mut $t, p: Pending<31>) -> Ready<31> {
            spot(state, p)
        }
    };
}
layouts!(perp_low, spot_low, Low);
layouts!(perp_high, spot_high, High);
#[cfg(test)]
use tests::*;
#[cfg(test)]
mod tests;
