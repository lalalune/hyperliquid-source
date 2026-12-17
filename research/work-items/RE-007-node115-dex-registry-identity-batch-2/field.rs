#![forbid(unsafe_code)]
#![allow(dead_code)]
//! ABI projections of two outlined #115 field writers. Only field and limit
//! are compared. The crate supplies the value codecs behind the call boundary.
use dex_registry::{msgpack, sub_deployers::SubDeployers};
use std::hint::black_box;

#[repr(C)]
struct Encoder {
    out: Vec<u8>,
    config: [u8; 3],
    named: u8,
}

// Only the tag space and storage of the two error envelopes are inferred.
#[repr(u64)]
enum WriteErr {
    Marker(std::io::Error),
    Data(std::io::Error),
}
enum EncodeErr {
    Write(WriteErr),
    Invalid,
    Depth,
    Other,
    Message(String),
}

#[inline(never)]
fn sequence(result: &mut Result<(), EncodeErr>, table: &SubDeployers, e: &mut Encoder) {
    table.encode_msgpack(&mut e.out);
    *result = Ok(());
}

#[inline(never)]
fn field(result: &mut Result<(), EncodeErr>, e: &mut Encoder, table: &SubDeployers) {
    if e.named == 1 {
        e.out.extend_from_slice(&[0xad]);
        e.out.extend_from_slice(b"sub_deployers");
    }
    sequence(result, table, e)
}

#[inline(never)]
fn integer(e: &mut Encoder, n: u64) -> Result<u64, WriteErr> {
    msgpack::write_u64(&mut e.out, n);
    // Keep the fallible writer ABI visible across the call. The actual
    // marker payload is ignored by the caller.
    black_box(Ok(n))
}

#[inline(never)]
fn limit(e: &mut Encoder, n: u64) -> Result<(), EncodeErr> {
    if e.named != 0 {
        e.out.extend_from_slice(&[0xba]);
        e.out.extend_from_slice(b"max_n_users_with_positions");
    }
    integer(e, n).map_err(EncodeErr::Write)?;
    Ok(())
}

fn main() {
    black_box(field as *const ());
    black_box(sequence as *const ());
    black_box(integer as *const ());
    let mut e = Encoder {
        out: Vec::new(),
        config: [0; 3],
        named: black_box(1),
    };
    let _ = black_box(limit(black_box(&mut e), black_box(2)));
}

#[test]
fn field_boundaries() {
    for named in [0, 1, 2] {
        let mut e = Encoder {
            out: Vec::new(),
            config: [0; 3],
            named,
        };
        let mut status = Err(EncodeErr::Depth);
        field(&mut status, &mut e, &SubDeployers::default());
        assert!(status.is_ok());
        let expected = if named == 1 {
            &b"\xadsub_deployers\x90"[..]
        } else {
            &[0x90]
        };
        assert_eq!(e.out, expected);
        for (n, suffix) in [
            (127, &b"\x7f"[..]),
            (128, &b"\xcc\x80"[..]),
            (u64::MAX, &b"\xcf\xff\xff\xff\xff\xff\xff\xff\xff"[..]),
        ] {
            e.out.clear();
            assert!(limit(&mut e, n).is_ok());
            let key = if named != 0 {
                &b"\xbamax_n_users_with_positions"[..]
            } else {
                &[]
            };
            assert_eq!(e.out, [key, suffix].concat());
        }
    }
}
