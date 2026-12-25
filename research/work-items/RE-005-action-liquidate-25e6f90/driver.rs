//! RE-005 #3912 static encoder probe. Output models only the Vec and naming flag.
//! Map and address definitions adapted from src/node115-alt-trading-action-serialize (MIT).
#![allow(dead_code)]
// Only the Vec and named flag are used here. Other fields model the rmp-serde config.
struct Output {
    bytes: Vec<u8>,
    depth: u16,
    human: bool,
    named: bool,
    mode: rmp_serde::config::BytesMode,
}
const _: () = assert!(std::mem::offset_of!(Output, named) == 27);
impl Output {
    #[inline(always)]
    fn map_key(&self) -> bool {
        // SAFETY: A Rust bool has one initialized byte, 0 or 1.
        // Inspect its representation for the tag and first key tests.
        let b = unsafe { std::ptr::addr_of!(self.named).cast::<u8>().read() };
        b == 1
    }
}
struct Tagged<'a> {
    ty: &'static str,
    variant: &'static str,
    key: &'static str,
    value: &'static str,
    delegate: &'a mut Output,
}
use rmp_serde::{encode::Error, Serializer};
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use serde::Serializer as Ser;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
mod hex {
    //! Hexadecimal text writers.
    //!
    //! The target formats these into a stack buffer through one shared, non-generic writer
    //! taking `(buffer, bytes, skip_leading_zero)` and then writes the text as a string.
    //! `primitive-types` has the same shape but is not in the offline registry, so this is an
    //! independent implementation of that interface.
    use serde::Serializer;

    /// Writes `0x` and the digits of `bytes` into `out`, returning the text written.
    /// With `skip_leading_zero`, a zero high nibble of the first byte is dropped.
    pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        out[0] = b'0';
        out[1] = b'x';
        let mut end = 2;
        for (index, byte) in bytes.iter().enumerate() {
            if index != 0 || !skip_leading_zero || byte >> 4 != 0 {
                out[end] = DIGITS[usize::from(byte >> 4)];
                end += 1;
            }
            out[end] = DIGITS[usize::from(byte & 15)];
            end += 1;
        }
        std::str::from_utf8(&out[..end]).expect("hexadecimal digits are ASCII")
    }

    /// Writes a fixed or variable byte string.
    pub fn serialize_raw<S: Serializer>(
        text: &mut [u8],
        bytes: &[u8],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        if bytes.is_empty() {
            serializer.serialize_str("0x")
        } else {
            serializer.serialize_str(to_hex_raw(text, bytes, false))
        }
    }
}
use crate::hex::serialize_raw;

macro_rules! fixed {
    ($($name:ident $size:literal),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; $size]);

        impl Serialize for $name {
            fn serialize<S: Ser>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut text = [0; 2 + 2 * $size];
                serialize_raw(&mut text, &self.0, serializer)
            }
        }
    )*};
}
fixed!(H160 20);
#[derive(Serialize, Ord, PartialOrd, Eq, PartialEq)]
pub struct Asset(u32);
/// Account address. The target names this wrapper around its 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// One of two iterators over the same items.
pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(left) => left.size_hint(),
            Self::Right(right) => right.size_hint(),
        }
    }
}

/// Iterator over either representation of a map.
pub struct Rows<I>(I);

impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(key, value)| (key, value))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Ser>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize)]
pub enum LiquidateRequest {
    Cross {
        liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,
    },
    Isolated {
        asset: Asset,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiquidateAction {
    pub user: Address,
    pub default_liquidator: Address,
    pub request: LiquidateRequest,
}
impl Output {
    #[inline(always)]
    fn record(&mut self, fields: u8) {
        if self.named {
            self.bytes.extend_from_slice(&[0x80 | fields]);
        } else {
            self.bytes.extend_from_slice(&[0x90 | fields]);
        }
    }
    #[inline(always)]
    fn literal(&mut self, text: &'static str) {
        assert!(text.len() < 32);
        self.bytes.extend_from_slice(&[0xa0 | (text.len() as u8)]);
        self.bytes.extend_from_slice(text.as_bytes());
    }
    #[inline(never)]
    fn newtype(&mut self, name: &'static str, v: &H160) -> Result<(), Error> {
        let mut ser = Serializer::new(&mut self.bytes).with_struct_map();
        serde::Serializer::serialize_newtype_struct(&mut ser, name, v)
    }
    #[inline(never)]
    fn field(
        w: &mut &mut Self,
        key: &'static str,
        r: &Option<L1Map<Address, BTreeSet<Asset>>>,
    ) -> Result<(), Error> {
        if w.named {
            rmp::encode::write_str(&mut w.bytes, key)?;
        }
        r.serialize(&mut Serializer::new(&mut w.bytes).with_struct_map())
    }
}
impl LiquidateAction {
    #[inline(never)]
    fn encode(&self, t: Tagged) -> Result<(), Error> {
        use rmp::encode::*;
        let w = t.delegate;
        w.record(4);
        let value = t.value;
        if w.map_key() {
            write_str(&mut w.bytes, t.key)?;
        }
        write_str(&mut w.bytes, value)?;
        let user = &self.user.0;
        if w.map_key() {
            w.literal("user");
        }
        w.newtype("Address", user)?;
        let other = &self.default_liquidator.0;
        if w.map_key() {
            w.literal("defaultLiquidator");
        }
        w.newtype("Address", other)?;
        // SAFETY: read the one initialized byte of the named flag.
        if unsafe { std::ptr::addr_of!(w.named).cast::<u8>().read() } != 0 {
            w.literal("request");
        }
        w.request(&self.request)?;
        Ok(())
    }
}
impl Output {
    #[inline(always)]
    fn request(&mut self, request: &LiquidateRequest) -> Result<(), Error> {
        use rmp::encode::*;
        let w = self;
        match request {
            LiquidateRequest::Isolated { asset } => {
                #[cfg(control)]
                w.bytes.extend_from_slice(&[0x81]);
                #[cfg(not(control))]
                write_map_len(&mut w.bytes, 1)?;
                Self::nested(&mut w.bytes, "Isolated")?;
                w.record(1);
                if w.named {
                    write_str(&mut w.bytes, "asset")?;
                }
                write_uint(&mut w.bytes, asset.0 as u64)?;
            }
            LiquidateRequest::Cross {
                liquidator_to_assets,
            } => {
                #[cfg(control)]
                w.bytes.extend_from_slice(&[0x81]);
                #[cfg(not(control))]
                write_map_len(&mut w.bytes, 1)?;
                Self::nested(&mut w.bytes, "Cross")?;
                w.record(1);
                Output::field(&mut &mut *w, "liquidator_to_assets", liquidator_to_assets)?;
            }
        }
        Ok(())
    }
}
impl LiquidateAction {
    fn wrap(&self, d: &mut Output) -> Result<(), Error> {
        self.encode(Tagged {
            ty: "Action",
            variant: "Liquidate",
            key: "type",
            value: "liquidate",
            delegate: d,
        })
    }
}
fn main() {
    black_box(LiquidateAction::wrap as fn(&_, &mut _) -> _);
    black_box(LiquidateAction::encode as fn(&_, Tagged) -> _);
    black_box(Output::newtype as fn(&mut _, _, &_) -> _);
    black_box(Output::field as fn(&mut &mut _, _, &_) -> _);
    black_box(Vec::<u64>::reserve as fn(&mut Vec<u64>, usize));
    {
        black_box(rmp::encode::write_uint::<Vec<u8>> as fn(&mut _, _) -> _);
        black_box(rmp::encode::write_str::<Vec<u8>> as fn(&mut _, &_) -> _);
    }
}

impl Output {
    #[inline]
    fn nested(v: &mut Vec<u8>, text: &'static str) -> Result<(), Error> {
        assert!(text.len() < 32);
        v.extend_from_slice(&[0xa0 | text.len() as u8]);
        v.extend_from_slice(text.as_bytes());
        Ok(())
    }
}
