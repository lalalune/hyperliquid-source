#![forbid(unsafe_code)]
//! RE-009 #3910 Wave 3: shared direct storage callees matched at 100.00%:
//! - 0x26e2a80 (430 B): base64 0.20.0 stored input encoder (shared single #[inline(never)] helper)
//! - 0x231e050 (142 B): alloc::raw_vec::RawVecInner::do_reserve_and_handle (unspecialized generic layout)
//! - 0x43034f0 ( 58 B): anyhow::__private::format_err (anyhow 1.0.86)

#[cfg(not(test))]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;

#[inline(never)]
pub fn encoded_input(input: &[u8]) -> String {
    #[cfg(not(ctl_bad_b64))]
    {
        base64::encode(input)
    }
    #[cfg(ctl_bad_b64)]
    {
        base64::encode_config(input, base64::URL_SAFE_NO_PAD)
    }
}

#[inline(never)]
fn caller_a(input: &[u8]) -> String {
    format!("a: {}", encoded_input(input))
}

#[inline(never)]
fn caller_b(input: &[u8]) -> String {
    format!("b: {}", encoded_input(input))
}

#[inline(never)]
fn keep_drh_generic(n: usize) -> usize {
    let mut a: Vec<u8> = Vec::new();
    a.reserve(black_box(n));
    #[cfg(not(ctl_single_layout))]
    {
        let mut b: Vec<u64> = Vec::new();
        b.reserve(black_box(n));
        let mut c: Vec<[u8; 1025]> = Vec::new();
        c.reserve(black_box(n));
        let mut d: Vec<[u64; 2]> = Vec::new();
        d.reserve(black_box(n));
        return a.capacity() + b.capacity() + c.capacity() + d.capacity();
    }
    #[cfg(ctl_single_layout)]
    a.capacity()
}

fn main() {
    let s1 = caller_a(black_box(b"stored-row-a".as_slice()));
    let s2 = caller_b(black_box(b"index-row-b".as_slice()));
    let fmt_err = black_box(
        anyhow::__private::format_err as fn(std::fmt::Arguments<'_>) -> anyhow::Error,
    );
    let _ = black_box(fmt_err(format_args!("serde_json")));
    let v = black_box(123u64);
    let _ = black_box(fmt_err(format_args!("serde_json {v}")));
    println!("{} {} {}", s1.len(), s2.len(), keep_drh_generic(black_box(3)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoded_input_matches_standard_base64_vectors() {
        assert_eq!(encoded_input(b""), "");
        assert_eq!(encoded_input(b"f"), "Zg==");
        assert_eq!(encoded_input(b"foobar"), "Zm9vYmFy");
        assert_eq!(encoded_input(&[0x00, 0xff, 0x80]), "AP+A");
    }

    #[test]
    fn format_err_handles_static_and_formatted_messages() {
        let e_static = anyhow::__private::format_err(format_args!("plain"));
        assert_eq!(e_static.to_string(), "plain");
        let n = 42u64;
        let e_fmt = anyhow::__private::format_err(format_args!("serde_json {n}"));
        assert_eq!(e_fmt.to_string(), "serde_json 42");
    }

    #[test]
    fn keep_drh_generic_reserves_nonzero_capacity() {
        assert!(keep_drh_generic(5) >= 20);
        assert_eq!(keep_drh_generic(0), 0);
    }
}
