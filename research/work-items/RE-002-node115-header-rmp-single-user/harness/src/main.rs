//! The alloy block header written as MessagePack with named fields (MIT). Harness only: it is compiled, never run.
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;
use alloy_consensus::Header;
use alloy_primitives::{Address, B256};

fn arg<T>() -> &'static T { black_box(unsafe { &*(std::env::args().count() as *const T) }) }
#[inline(never)]
fn named<T: serde::Serialize>(v: &T) { black_box(rmp_serde::to_vec_named(v).is_ok()); }

/// A block record around the header.
#[derive(serde::Serialize)]
pub struct Sealed { header: Header, hash: B256 }

/// A record with byte texts: more users of `serialize_bytes`.
#[derive(serde::Serialize)]
pub struct Raw { a: B256, b: Address, c: B256, d: B256, e: Blob, f: Blob }
pub struct Blob(pub Vec<u8>);
impl serde::Serialize for Blob { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.serialize_bytes(&self.0) } }

/// Lists of one-byte numbers go through `collect_seq`, which writes the length of a byte text on its own: a second user of `write_bin_len`.
#[derive(serde::Serialize)]
pub struct Lists { a: Vec<u8>, b: Vec<i8>, c: Vec<u8> }

/// A second record written from a header. The method belongs to `Header`, so rustc puts it into the codegen unit of the header writer:
/// that unit then has several keys for `serialize_field::<U256>`, and the key stays an argument.
#[cfg(sums)]
mod sums {
    use super::Header;
    use serde::ser::{Serialize, SerializeStruct, Serializer};
    trait Sums { fn sums<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error>; }
    impl Sums for Header {
        #[inline(never)]
        fn sums<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut r = s.serialize_struct("Totals", 9)?;
            r.serialize_field("first", &self.difficulty)?;
            r.serialize_field("second", &self.difficulty)?;
            r.serialize_field("third", &self.difficulty)?;
            r.serialize_field("fourth", &self.difficulty)?;
            r.serialize_field("fifth", &self.difficulty)?;
            r.serialize_field("sixth", &self.difficulty)?;
            r.serialize_field("seventh", &self.difficulty)?;
            r.serialize_field("eighthSum", &self.difficulty)?;
            r.serialize_field("total", &self.difficulty)?;
            r.end()
        }
    }
    pub struct Totals<'a>(pub &'a Header);
    impl Serialize for Totals<'_> { fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { self.0.sums(s) } }
}

fn main() {
    named(arg::<Sealed>());
    #[cfg(sums)] named(&sums::Totals(arg::<Header>()));
    named(arg::<Raw>());
    named(arg::<Lists>());
}
