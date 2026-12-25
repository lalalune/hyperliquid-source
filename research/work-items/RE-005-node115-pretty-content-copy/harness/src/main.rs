//! serde's private `Content` written by serde_json's indented writer (MIT). Compiled only, never run.
//! serde buffers the content of a tuple or struct variant that stands inside an internally tagged enum.
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

type Pretty<'a> = serde_json::ser::PrettyFormatter<'a>;
type Out<'a> = &'a mut serde_json::Serializer<&'a mut Vec<u8>, Pretty<'a>>;

#[derive(Serialize)]
pub enum Operation {
    Pair(u32, String),
    Named { rate: f64, name: String },
}
#[derive(Serialize)]
#[serde(tag = "type")]
pub enum Action { Deploy(Operation) }

fn arg<T>() -> &'static T { black_box(unsafe { &*(std::env::args().count() as *const T) }) }
#[inline(never)]
fn pretty<T: Serialize>(v: &T) { black_box(serde_json::to_vec_pretty(v).is_ok()); }

/// Second users of the text and variant writers, in a module of their own: this decides how rustc merges the codegen units.
mod variant { #[derive(serde::Serialize)] pub enum Variant { A(u32, u64), B { a: u32, b: String }, C(String) } }
/// `collect_str`: a second user of `format_escaped_str_contents`.
mod shown {
    pub struct Shown(pub u64);
    impl serde::Serialize for Shown { fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) } }
}
use shown::Shown;
use variant::Variant;

/// Second users of itoa's u32 and u64 writers. The self type `PrettyFormatter` puts the methods into the unit of serde_json's writers.
trait Digits { fn small(&mut self, out: &mut Vec<u8>, a: u32) -> bool; fn large(&mut self, out: &mut Vec<u8>, a: u64) -> bool; }
impl Digits for Pretty<'_> {
    #[inline(never)] fn small(&mut self, out: &mut Vec<u8>, a: u32) -> bool { serde_json::ser::Formatter::write_u32(self, out, a).is_ok() }
    #[inline(never)] fn large(&mut self, out: &mut Vec<u8>, a: u64) -> bool { serde_json::ser::Formatter::write_u64(self, out, a).is_ok() }
}
fn digits(f: &mut Pretty<'static>, out: &mut Vec<u8>) {
    black_box(f.small(out, black_box(1)));
    black_box(f.large(out, black_box(1)));
}

/// Weight: plain statements in a method of `Vec<u8>`. They keep the unit of `alloc::vec` apart from the unit of the writers.
trait Weight { fn weigh(&self, x: u64) -> u64; }
macro_rules! heavy { ($x:ident) => { heavy!(@ $x heavy!(@ $x heavy!(@ $x heavy!(@ $x heavy!(@ $x { black_box($x); }))))) }; (@ $x:ident $($t:tt)*) => { { $($t)*; $($t)*; $($t)*; $($t)*; $($t)* } } }
impl Weight for Vec<u8> { #[inline(never)] fn weigh(&self, x: u64) -> u64 { heavy!(x); x + self.len() as u64 } }

fn main() {
    black_box(arg::<Vec<u8>>().weigh(1));
    pretty(arg::<Action>());
    pretty(arg::<Variant>());
    pretty(arg::<Vec<Variant>>());
    black_box(<serde_json::ser::Compound<&mut Vec<u8>, Pretty> as serde::ser::SerializeMap>::serialize_key::<str> as *const ());
    pretty(arg::<Shown>());
    pretty(arg::<Vec<Shown>>());
    black_box(serde_json::to_vec(arg::<(u32, i32, u64, i64)>()).is_ok());
    black_box(digits as fn(&mut Pretty<'static>, &mut Vec<u8>));
    black_box(<Pretty as serde_json::ser::Formatter>::write_byte_array::<Vec<u8>> as *const ());
    black_box(<Out as serde::Serializer>::serialize_bytes as *const ());
}
