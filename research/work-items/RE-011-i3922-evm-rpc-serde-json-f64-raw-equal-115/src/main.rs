#![forbid(unsafe_code)]
#![allow(dead_code)]

//! Clean-room `#![forbid(unsafe_code)]` reconstruction of 7 unmatched Node #115 `serde_json`
//! `serialize_f64` monomorphizations (`230 B` x 7 = `1,610 B` -> `100.00%` raw-equal, strictly
//! tagged `dependency: "serde_json"`, `component: "evm-rpc"`).

use serde::Serialize;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn ser_f64_vec(v: &f64, out: &mut &mut Vec<u8>) -> serde_json::Result<()> {
    let mut ser = serde_json::Serializer::new(&mut **out);
    v.serialize(&mut ser)
}

#[inline(never)]
pub fn keep_rawvec_layout_polymorphic(v: &mut Vec<u64>, s: &[u64]) {
    v.extend_from_slice(s);
}

#[used]
pub static K1: fn(&f64, &mut &mut Vec<u8>) -> serde_json::Result<()> = ser_f64_vec;
#[used]
pub static K2: fn(&mut Vec<u64>, &[u64]) = keep_rawvec_layout_polymorphic;

fn main() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serializes_finite_and_non_finite_f64_matching_serde_json() {
        let mut buf = Vec::new();
        let mut r = &mut buf;
        ser_f64_vec(&1.5, &mut r).unwrap();
        assert_eq!(buf, b"1.5");

        buf.clear();
        let mut r2 = &mut buf;
        ser_f64_vec(&f64::NAN, &mut r2).unwrap();
        assert_eq!(buf, b"null");

        buf.clear();
        let mut r3 = &mut buf;
        ser_f64_vec(&f64::INFINITY, &mut r3).unwrap();
        assert_eq!(buf, b"null");
    }
}
