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
leaf!(kind, [u8; 21]);
leaf!(address, [u8; 20]);
leaf!(big, u128);
leaf!(value, [u64; 4]);
#[inline(never)]
fn blob_values(s: &mut Writer, v: &[u64; 3]) -> Status {
    std::hint::black_box(v);
    Ok(key(s, "hashes")?)
}
#[inline(never)]
fn auth_values(s: &mut Writer, v: &[u64; 3]) -> Status {
    std::hint::black_box(v);
    Ok(key(s, "authorizations")?)
}
#[inline(never)]
fn newtype(s: &mut Writer, k: &str, v: &[u64; 3]) -> Status {
    std::hint::black_box(v);
    Ok(key(s, k)?)
}
#[inline(never)]
fn recipient(s: &mut Writer, v: &[u8; 21]) -> Status {
    if s.named {
        key(s, "to")?;
    }
    kind(v, s)
}
#[inline(never)]
fn destination(s: &mut Writer, v: &[u8; 20]) -> Status {
    if s.named {
        key(s, "to")?;
    }
    address(v, s)
}
#[inline(never)]
fn blob_fee(s: &mut Writer, v: &u128) -> Status {
    if s.named {
        key(s, "maxFeePerBlobGas")?;
    }
    big(v, s)
}
#[inline(never)]
fn amount(s: &mut Writer, k: &str, v: &[u64; 4]) -> Status {
    if s.named {
        key(s, k)?;
    }
    value(v, s)
}
#[inline(never)]
fn access(s: &mut Writer, v: &[u64; 3]) -> Status {
    if s.named {
        key(s, "accessList")?;
    }
    newtype(s, "AccessList", v)
}
#[inline(never)]
fn hashes(s: &mut Writer, v: &[u64; 3]) -> Status {
    if s.named {
        key(s, "blobVersionedHashes")?;
    }
    blob_values(s, v)
}
#[inline(never)]
fn authorizations(s: &mut Writer, v: &[u64; 3]) -> Status {
    if s.named {
        key(s, "authorizationList")?;
    }
    auth_values(s, v)
}

fn main() {
    std::hint::black_box((
        key as *const (),
        kind as *const (),
        address as *const (),
        big as *const (),
        value as *const (),
        newtype as *const (),
        blob_values as *const (),
        auth_values as *const (),
    ));
    let s = &mut Writer {
        out: &mut Trace::default(),
        depth: 0,
        human: false,
        named: std::hint::black_box(true),
    };
    let _ = recipient(s, std::hint::black_box(&[0; 21]));
    let _ = destination(s, std::hint::black_box(&[0; 20]));
    let _ = blob_fee(s, std::hint::black_box(&1));
    let _ = amount(
        s,
        std::hint::black_box("value"),
        std::hint::black_box(&[0; 4]),
    );
    let _ = access(s, std::hint::black_box(&[0; 3]));
    let _ = hashes(s, std::hint::black_box(&[0; 3]));
    let _ = authorizations(s, std::hint::black_box(&[0; 3]));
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
    fn separate_to_roles() {
        check("to", "kind", |s| recipient(s, &[1; 21]));
        check("to", "address", |s| destination(s, &[255; 20]));
    }
    #[test]
    fn forwarded_key_and_fee() {
        check("value", "value", |s| amount(s, "value", &[u64::MAX; 4]));
        check("other", "value", |s| amount(s, "other", &[0; 4]));
        check("maxFeePerBlobGas", "big", |s| blob_fee(s, &u128::MAX));
    }
    #[test]
    fn list_writers() {
        check("accessList", "AccessList", |s| access(s, &[0; 3]));
        check("authorizationList", "authorizations", |s| {
            authorizations(s, &[0; 3])
        });
        check("blobVersionedHashes", "hashes", |s| hashes(s, &[0; 3]));
    }
}
