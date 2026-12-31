//! One record with a list of text pairs behind a one-field tuple struct, written with rmp-serde 1.3.0 through a
//! borrowed buffer whose writes reserve fallibly, with struct maps. Only the machine code of
//! `serialize_newtype_struct::<Vec<Pair>>` (with `collect_seq` opened inside it) is compared with node #115.
//! `Others`, `ByHand`, `strext`, `growext` and the ballast are build devices; they say nothing about the types or
//! crates of the node.
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// The buffer model of `RE-001-node115-cloid-tracker-writers`: a byte vector whose writes reserve with `try_reserve`.
#[derive(Default)]
pub struct Buffer(pub Vec<u8>);
impl std::io::Write for Buffer {
    #[inline]
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.write_all(b)?;
        Ok(b.len())
    }
    #[inline]
    fn write_all(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.0.try_reserve(b.len()).map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        self.0.extend_from_slice(b);
        Ok(())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A list of text pairs behind a one-field tuple struct. The node's caller `0x44bfa30` passes the texts
/// `namedOutcomes` (field key, 0x7d2d9d) and `UnvalidatedCollection` (struct name, 0x7d39d4) for this value.
#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);
/// Two texts as a tuple struct: it is written as an array header and two texts, with none of the byte-string
/// handling that rmp-serde gives a plain tuple. The name is a stand-in.
#[derive(Serialize, Default)]
pub struct Pair(pub String, pub String);
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterQuestion {
    pub quote_token: u64,
    pub question_name_and_description: Pair,
    pub fallback_name_and_description: Pair,
    pub named_outcomes: UnvalidatedCollection<Vec<Pair>>,
}

/// Further sequences: with them the function that closes a sequence has several callers and stays a call.
#[derive(Serialize, Default)]
pub struct Others {
    pub a: Vec<u64>,
    pub b: Vec<u32>,
}

/// A sequence opened by hand. `serialize_seq` is `#[inline]`, so this type's unit gets its own copy of it and becomes
/// a second user of `UnknownLengthCompound::from`. That function is then no longer private to the unit of the
/// list writer, and LLVM does not replace its pointer argument by the values read through it.
#[cfg(feature = "byhand")]
pub struct ByHand(pub Vec<u64>);
#[cfg(feature = "byhand")]
impl Serialize for ByHand {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq;
        let mut seq = s.serialize_seq(Some(self.0.len()))?;
        for x in &self.0 {
            seq.serialize_element(x)?;
        }
        seq.end()
    }
}

/// Further writers for the integer and length functions of `rmp::encode`. They make that module's codegen unit large,
/// so that rustc merges the unit of `rmp::encode::str::write_str` into the unit of the list writer and leaves
/// `write_array_len` and `write_marker` outside it. With all three in one unit the build has none of the
/// eight tests of the result of `write_str` that the node has.
#[cfg(feature = "ballast")]
mod ballast {
    use std::hint::black_box;
    use std::io::{Result, Write};
    macro_rules! writers { ($($n:ident)*) => {
        $( pub struct $n(pub Vec<u8>);
           impl Write for $n {
               fn write(&mut self, b: &[u8]) -> Result<usize> { self.0.write(b) }
               fn flush(&mut self) -> Result<()> { Ok(()) }
           } )*
        pub fn keep() { $(
            black_box(rmp::encode::write_uint::<$n> as *const ());
            black_box(rmp::encode::write_sint::<$n> as *const ());
            black_box(rmp::encode::write_array_len::<$n> as *const ());
            black_box(rmp::encode::write_map_len::<$n> as *const ());
            black_box(rmp::encode::write_bin_len::<$n> as *const ());
            black_box(rmp::encode::write_ext_meta::<$n> as *const ());
        )* }
    } }
    include!("ballast_names.rs");
}

/// A second user of the text writer for a byte vector, in another codegen unit. Without it that writer has one
/// caller, `serialize_str` of the buffering serializer, is opened inside it, and `serialize_str` then stays a call
/// in the list writer; the node calls the text writer there directly.
#[cfg(feature = "strext")]
mod strext {
    pub fn keep() {
        std::hint::black_box(rmp::encode::write_str::<Vec<u8>> as *const ());
    }
}

/// A vector with 8-byte elements that reserves. The grow helper of `Vec::reserve` takes element size and alignment
/// as arguments; while every caller passes 1 and 1, LLVM drops both arguments. The node passes them.
#[cfg(feature = "growext")]
mod growext {
    pub fn keep() {
        let mut v: Vec<u64> = std::hint::black_box(Vec::new());
        v.reserve(std::hint::black_box(3));
        std::hint::black_box(v);
    }
}

fn main() {
    #[cfg(feature = "strext")]
    strext::keep();
    #[cfg(feature = "growext")]
    growext::keep();
    #[cfg(feature = "ballast")]
    ballast::keep();
    #[cfg(feature = "byhand")]
    {
        let h = black_box(ByHand(Vec::new()));
        let mut b = Buffer::default();
        let mut se = rmp_serde::Serializer::new(&mut b).with_struct_map();
        black_box(h.serialize(&mut se).is_ok());
        black_box(b.0);
    }
    let o = black_box(Others::default());
    let mut b = Buffer::default();
    let mut se = rmp_serde::Serializer::new(&mut b).with_struct_map();
    black_box(o.serialize(&mut se).is_ok());
    black_box(b.0);
    let a = black_box(RegisterQuestion {
        quote_token: 0,
        question_name_and_description: Pair::default(),
        fallback_name_and_description: Pair::default(),
        named_outcomes: UnvalidatedCollection(Vec::new()),
    });
    let mut b = Buffer::default();
    let mut se = rmp_serde::Serializer::new(&mut b).with_struct_map();
    black_box(a.serialize(&mut se).is_ok());
    black_box(b.0);
}
