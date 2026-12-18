#![forbid(unsafe_code)]
//! Field writers. Leaf calls record their role and propagate injected errors.
use std::io;

#[derive(Debug)]
pub enum Failure {
    Marker(io::Error),
    Data(io::Error),
}
#[derive(Debug)]
pub enum Error {
    Write(Failure),
    Length,
    Model(&'static str),
    Depth,
    Syntax(String),
}
type Status = Result<(), Error>;

#[derive(Debug, PartialEq)]
enum Event {
    Fee(u128),
    Access(String, [u64; 3]),
}

#[derive(Default)]
#[repr(C)]
struct Writer {
    bytes: Vec<u8>,
    depth: u16,
    human: u8,
    named: u8,
    event: Option<Event>,
    fail: bool,
}
#[inline(never)]
fn fee(v: &u128, s: &mut Writer) -> Status {
    s.event = Some(Event::Fee(*v));
    if s.fail {
        Err(Error::Depth)
    } else {
        Ok(())
    }
}
#[inline(never)]
fn newtype(s: &mut Writer, k: &str, v: &[u64; 3]) -> Status {
    s.event = Some(Event::Access(k.into(), *v));
    if s.fail {
        Err(Error::Depth)
    } else {
        Ok(())
    }
}
#[inline(always)]
fn name(s: &mut Writer, k: &str) {
    if s.named == 1 {
        s.bytes.extend_from_slice(&[0xa0 | k.len() as u8]);
        s.bytes.extend_from_slice(k.as_bytes());
    }
}
#[inline(never)]
fn blob(s: &mut Writer, v: &u128) -> Status {
    name(s, "maxFeePerBlobGas");
    fee(v, s)
}
#[inline(never)]
fn access(s: &mut Writer, v: &[u64; 3]) -> Status {
    name(s, "accessList");
    newtype(s, "AccessList", v)
}
fn main() {
    use std::hint::black_box;
    // Exercise reserve for another element layout so rustc retains both layout arguments.
    let mut words = Vec::<u64>::new();
    words.reserve(black_box(8));
    black_box(words);
    black_box((fee as *const (), newtype as *const ()));
    let s = &mut black_box(Writer {
        named: 1,
        ..Default::default()
    });
    let _ = blob(s, black_box(&0));
    let _ = access(s, black_box(&[0; 3]));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check_field(key: &[u8], expected: Event, write: impl Fn(&mut Writer) -> Status) {
        for flag in [0, 1, 2, 255] {
            for slack in [0, 1, key.len() - 1, key.len(), key.len() + 1] {
                for fail in [false, true] {
                    let mut bytes = Vec::with_capacity(3 + slack);
                    bytes.extend_from_slice(b"pre");
                    let mut s = Writer {
                        bytes,
                        named: flag,
                        fail,
                        ..Default::default()
                    };
                    let status = write(&mut s);
                    assert_eq!(&s.bytes[..3], b"pre");
                    assert_eq!(&s.bytes[3..], if flag == 1 { key } else { &[] });
                    assert_eq!(s.event.as_ref(), Some(&expected));
                    if fail {
                        assert!(matches!(status, Err(Error::Depth)))
                    } else {
                        status.unwrap()
                    }
                }
            }
        }
    }
    #[test]
    fn fee_field() {
        check_field(b"\xb0maxFeePerBlobGas", Event::Fee(u128::MAX), |s| {
            blob(s, &u128::MAX)
        });
    }
    #[test]
    fn list_field() {
        let value = [0, 1, u64::MAX];
        check_field(
            b"\xaaaccessList",
            Event::Access("AccessList".into(), value),
            |s| access(s, &value),
        );
    }
}
