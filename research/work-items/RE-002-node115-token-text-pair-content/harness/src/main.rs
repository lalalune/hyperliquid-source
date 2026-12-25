//! Buffered action fields: a collection of (token, text) pairs written into serde's private `Content` (MIT).
//! serde buffers the fields of a struct variant that stands inside an internally tagged enum.
use serde::{Serialize, Serializer};
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(Serialize)]
struct Token(u64);
struct Unvalidated<T>(T);
impl<T: Serialize> Serialize for Unvalidated<T> {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.unvalidated(&self.0) }
}
/// The writer as a method of the serializer: it then belongs to the codegen unit of the serializer, where its callers are,
/// and LLVM passes the number instead of its address.
trait Tagged: Serializer { fn unvalidated<T: Serialize>(self, v: &T) -> Result<Self::Ok, Self::Error>; }
impl<S: Serializer> Tagged for S {
    #[inline(never)]
    fn unvalidated<T: Serialize>(self, v: &T) -> Result<S::Ok, S::Error> { self.serialize_newtype_struct("Unvalidated", v) }
}
#[derive(Serialize)]
struct UnvalidatedCollection<T>(T);
#[derive(Serialize)]
struct UnvalidatedString(UnvalidatedCollection<String>);
type Rows = UnvalidatedCollection<Vec<(Unvalidated<Token>, UnvalidatedString)>>;
#[derive(Serialize)]
enum Operation {
    First { rows: Rows, name: UnvalidatedString },
    Second { rows: Rows, more: Rows },
}
#[derive(Serialize)]
#[serde(tag = "type")]
enum Action { Deploy(Operation) }
fn main() {
    let a: &Action = black_box(unsafe { &*(std::env::args().count() as *const Action) });
    black_box(serde_json::to_vec(a).is_ok());
    black_box(rmp_serde::to_vec(a).is_ok());
    black_box(token_pairs::write(black_box(&token_pairs::Whole::Part(token_pairs::Part::Row(1, String::new(), 2)))));
}
