//! A user of every MessagePack integer writer over `rmp_serde`'s byte buffer, shaped like a JSON value.
//! `errs` is a harness device: `boxed` puts a vtable of `io::Error` into the program, and the ten small functions give
//! the module the size at which rustc, with 4 codegen units, places it with `rmp::encode::sint` and not with
//! `rmp::encode::uint`. See the README.
use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
pub enum Number { Pos(u64), Neg(i64), Float(f64) }
impl Serialize for Number {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match *self { Number::Pos(u) => s.serialize_u64(u), Number::Neg(i) => s.serialize_i64(i), Number::Float(f) => s.serialize_f64(f) }
    }
}
pub enum Value { Null, Bool(bool), Number(Number), Text(String), Array(Vec<Value>), Object(std::collections::BTreeMap<String, Value>) }
impl Serialize for Value {
    #[inline]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Value::Null => s.serialize_unit(), Value::Bool(b) => s.serialize_bool(*b), Value::Number(n) => n.serialize(s), Value::Text(t) => s.serialize_str(t),
            Value::Array(v) => { let mut q = s.serialize_seq(Some(v.len()))?; for x in v { q.serialize_element(x)?; } q.end() }
            Value::Object(m) => { let mut q = s.serialize_map(Some(m.len()))?; for (k, v) in m { q.serialize_entry(k, v)?; } q.end() }
        }
    }
}
mod errs {
    #[inline(never)]
    pub fn boxed(e: std::io::Error) -> Box<dyn std::error::Error> { Box::new(e) }
    #[inline(never)]
    pub fn text0(n: usize) -> String { format!("{n} of 0") }
    #[inline(never)]
    pub fn text1(n: usize) -> String { format!("{n} of 1") }
    #[inline(never)]
    pub fn text2(n: usize) -> String { format!("{n} of 2") }
    #[inline(never)]
    pub fn text3(n: usize) -> String { format!("{n} of 3") }
    #[inline(never)]
    pub fn text4(n: usize) -> String { format!("{n} of 4") }
    #[inline(never)]
    pub fn text5(n: usize) -> String { format!("{n} of 5") }
    #[inline(never)]
    pub fn text6(n: usize) -> String { format!("{n} of 6") }
    #[inline(never)]
    pub fn text7(n: usize) -> String { format!("{n} of 7") }
    #[inline(never)]
    pub fn text8(n: usize) -> String { format!("{n} of 8") }
    #[inline(never)]
    pub fn text9(n: usize) -> String { format!("{n} of 9") }
}
pub fn run() {
    println!("{}", errs::boxed(std::io::Error::other("a")));
    println!("{}", errs::text0(std::env::args().count()));
    println!("{}", errs::text1(std::env::args().count()));
    println!("{}", errs::text2(std::env::args().count()));
    println!("{}", errs::text3(std::env::args().count()));
    println!("{}", errs::text4(std::env::args().count()));
    println!("{}", errs::text5(std::env::args().count()));
    println!("{}", errs::text6(std::env::args().count()));
    println!("{}", errs::text7(std::env::args().count()));
    println!("{}", errs::text8(std::env::args().count()));
    println!("{}", errs::text9(std::env::args().count()));
    let arg = std::env::args().next().unwrap();
    let m = std::iter::once(("a".to_string(), Value::Text(arg))).collect();
    let _ = core::hint::black_box(rmp_serde::to_vec_named(&Value::Object(m)));
}
