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
impl From<Failure> for Error {
    fn from(x: Failure) -> Self {
        Self::Write(x)
    }
}
type Status = Result<(), Error>;

#[derive(Default)]
struct Trace {
    events: Vec<String>,
    fail_at: Option<usize>,
}
#[repr(C)]
struct Writer<'a> {
    out: &'a mut Trace,
    depth: u16,
    human: bool,
    named: bool,
}
#[inline(never)]
fn key(s: &mut Writer, k: &str) -> Result<(), Failure> {
    if s.out.fail_at == Some(s.out.events.len()) {
        return Err(std::hint::black_box(Failure::Data(
            io::ErrorKind::WriteZero.into(),
        )));
    }
    s.out.events.push(k.into());
    Ok(())
}
macro_rules! leaf {
    ($f:ident,$ty:ty) => {
        #[inline(never)]
        fn $f(v: &$ty, s: &mut Writer) -> Status {
            std::hint::black_box(v);
            Ok(key(s, stringify!($f))?)
        }
    };
}
leaf!(hash, [u8; 32]);
leaf!(filter, [u8; 256]);
leaf!(optional, [u64; 2]);

#[inline(never)]
fn root(s: &mut Writer, k: &str, v: &[u8; 32]) -> Status {
    if s.named {
        key(s, k)?;
    }
    hash(v, s)
}

#[inline(never)]
fn bloom(s: &mut Writer, v: &[u8; 256]) -> Status {
    if s.named {
        key(s, "logsBloom")?;
    }
    filter(v, s)
}
#[inline(never)]
fn blob(s: &mut Writer, v: &[u64; 2]) -> Status {
    if s.named {
        key(s, "blobGasUsed")?;
    }
    optional(v, s)
}
fn main() {
    use std::hint::black_box;
    black_box((
        key as *const (),
        hash as *const (),
        filter as *const (),
        optional as *const (),
    ));
    let s = &mut Writer {
        out: &mut Trace::default(),
        depth: 0,
        human: false,
        named: black_box(true),
    };
    let _ = root(s, black_box("mixHash"), black_box(&[0; 32]));

    let _ = bloom(s, black_box(&[0; 256]));
    let _ = blob(s, black_box(&[1, 0]));
}
#[cfg(test)]
mod tests {
    use super::*;
    fn check(name: &str, leaf: &str, field: impl Fn(&mut Writer) -> Status) {
        for named in [false, true] {
            let expected = if named { vec![name, leaf] } else { vec![leaf] };
            for stop in 0..=expected.len() {
                let mut out = Trace {
                    fail_at: Some(stop),
                    ..Default::default()
                };
                let result = field(&mut Writer {
                    out: &mut out,
                    depth: 0,
                    human: false,
                    named,
                });
                assert_eq!(out.events, expected[..stop]);
                if stop == expected.len() {
                    result.unwrap()
                } else {
                    assert!(
                        matches!(result,Err(Error::Write(Failure::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
                    )
                }
            }
        }
    }
    #[test]
    fn hash_and_fixed_fields() {
        check("mixHash", "hash", |s| root(s, "mixHash", &[0; 32]));
        check("receiptsRoot", "hash", |s| {
            root(s, "receiptsRoot", &[255; 32])
        });
        check("logsBloom", "filter", |s| bloom(s, &[0; 256]));
    }
    #[test]
    fn forwarded_option() {
        for v in [[0, 0], [1, u64::MAX]] {
            check("blobGasUsed", "optional", |s| blob(s, &v));
        }
    }
}
