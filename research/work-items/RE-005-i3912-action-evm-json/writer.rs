//! RE-005 #3912. Project the writer slot used by the #115 JSON evmRawTx arms.
//! This models only the successful, in-memory JSON value write.
#![forbid(unsafe_code)]
use serde::Serialize;
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn prefixed(bytes: &[u8]) -> String {
    const_hex::encode_prefixed(bytes)
}

#[cfg(not(control))]
#[inline(never)]
fn text(bytes: &[u8], out: &mut &mut Vec<u8>) {
    let writer = &mut **out;
    let value = prefixed(bytes);
    value
        .serialize(&mut serde_json::Serializer::pretty(writer))
        .unwrap()
}

// Hold the serializer across the allocation instead. The output is unchanged.
#[cfg(control)]
#[inline(never)]
fn text(
    bytes: &[u8],
    out: &mut serde_json::Serializer<&mut Vec<u8>, serde_json::ser::PrettyFormatter>,
) {
    let value = prefixed(bytes);
    value.serialize(out).unwrap()
}

// Keep the escape and reserve functions shared with other callers.
struct Displayed<'a>(&'a u64);
impl Serialize for Displayed<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self.0)
    }
}
fn display(v: &u64) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec_pretty(&Displayed(v))
}
fn grow(dest: &mut Vec<u64>, more: &[u64]) {
    dest.extend_from_slice(more)
}
fn main() {
    black_box(display as fn(&_) -> _);
    black_box(grow as fn(&mut _, &_));
    black_box(text as fn(&_, &mut _));
}

#[test]
fn lowercase_prefixed_preserves_leading_zeroes() {
    for len in [
        0, 1, 2, 15, 16, 17, 31, 32, 33, 63, 64, 65, 255, 256, 257, 4096,
    ] {
        let input: Vec<_> = (0..len).map(|n| n as u8).collect();
        let mut expect = String::from("\"0x");
        for b in &input {
            use std::fmt::Write;
            write!(expect, "{b:02x}").unwrap();
        }
        expect.push('"');
        for extra in [0, 1, expect.len() - 1, expect.len()] {
            let prefix = b"\"data\": ";
            let mut output = Vec::with_capacity(prefix.len() + extra);
            output.extend_from_slice(prefix);
            #[cfg(not(control))]
            text(&input, &mut &mut output);
            #[cfg(control)]
            text(&input, &mut serde_json::Serializer::pretty(&mut output));
            assert_eq!(&output[..prefix.len()], prefix);
            assert_eq!(&output[prefix.len()..], expect.as_bytes());
        }
    }
}
