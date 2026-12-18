// Independently authored MIT layout probe. Not an inferred application type.
#![deny(unsafe_op_in_unsafe_fn)]
#![allow(dead_code)]
use serde::de::Visitor;
#[repr(u64)]
#[derive(Debug)]
enum Tag { A, B, C, D }
#[repr(C)]
#[derive(Debug)]
pub struct Value { prefix: [u8; 40], tag: Tag }
struct Probe;
impl<'de> Visitor<'de> for Probe {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a tuple of size 2")
    }
}
fn main() {
    assert_eq!(std::mem::size_of::<Value>(), 48);
    assert_eq!(std::mem::offset_of!(Value, tag), 40);
    assert_eq!(std::mem::size_of::<Result<Value, rmp_serde::decode::Error>>(), 48);
    use serde::de::Error;
    let n = std::hint::black_box(7);
    std::hint::black_box(rmp_serde::decode::Error::custom(format_args!("other {}", n)));
    std::hint::black_box(rmp_serde::decode::Error::custom(format_args!("other {} {}", n, n)));
    let f = std::hint::black_box(value_bool);
    for input in [false, true] {
        let result = f(std::hint::black_box(input));
        assert_eq!(result.unwrap_err().to_string(), format!("invalid type: boolean `{input}`, expected a tuple of size 2"));
    }
    println!("PASS: false and true reject with the expected message");
}

#[no_mangle]
#[inline(never)]
pub fn value_bool(input: bool) -> Result<Value, rmp_serde::decode::Error> {
    Probe.visit_bool(input)
}
