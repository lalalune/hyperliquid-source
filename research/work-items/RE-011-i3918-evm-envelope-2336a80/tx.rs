#![forbid(unsafe_code)]
//! Transaction field dispatch. The sink records calls at the leaf-codec boundary.
use std::io;

#[derive(Debug)]
pub enum WriteError {
    Marker(io::Error),
    Data(io::Error),
}
#[derive(Debug)]
pub enum Error {
    Write(WriteError),
    Length,
    Model(&'static str),
    Depth,
    Syntax(String),
}
impl From<WriteError> for Error {
    fn from(x: WriteError) -> Self {
        Self::Write(x)
    }
}
pub enum Marker {
    Map(u8),
    Array(u8),
}
type Status = Result<(), Error>;

#[derive(Default)]
struct Trace {
    events: Vec<String>,
    fail_at: Option<usize>,
}
#[repr(C)]
pub struct Writer<'a> {
    out: &'a mut Trace,
    depth: u16,
    human: bool,
    named: bool,
}
impl Writer<'_> {
    fn emit(&mut self, event: String) -> Result<(), WriteError> {
        // Keep writes through the external serializer opaque to the dispatcher.
        std::hint::black_box(&mut *self);
        if self.out.fail_at == Some(self.out.events.len()) {
            return Err(std::hint::black_box(WriteError::Data(
                io::ErrorKind::WriteZero.into(),
            )));
        }
        self.out.events.push(event);
        Ok(())
    }
}
#[inline(never)]
fn map(s: &mut Writer, n: u32) -> Result<Marker, WriteError> {
    s.emit(format!("map:{n}"))?;
    Ok(Marker::Map(n as u8))
}
#[inline(never)]
fn array(s: &mut Writer, n: u32) -> Result<Marker, WriteError> {
    s.emit(format!("array:{n}"))?;
    Ok(Marker::Array(n as u8))
}
#[inline(never)]
fn key(s: &mut Writer, k: &str) -> Result<(), WriteError> {
    s.emit(k.into())
}
#[inline(always)]
fn header(s: &mut Writer, n: u32) -> Status {
    if s.named {
        map(s, n)?;
    } else {
        array(s, n)?;
    }
    Ok(())
}
#[inline(always)]
fn field<T>(s: &mut Writer, k: &str, v: &T, f: fn(&T, &mut Writer) -> Status) -> Status {
    if s.named {
        key(s, k)?;
    }
    f(v, s)
}
#[inline(never)]
fn signature(v: &[u8; 65], s: &mut Writer) -> Status {
    Ok(s.emit(format!("sig:{}", v[0]))?)
}
type Payload = [u128; 13];
macro_rules! body {
    ($name:ident) => {
        #[inline(never)]
        fn $name(v: &Payload, s: &mut Writer) -> Status {
            Ok(s.emit(format!("{}:{}", stringify!($name), v[0]))?)
        }
    };
}
body!(legacy);
body!(tx2930);
body!(tx1559);
body!(tx4844);
body!(tx7702);
#[repr(u64)]
pub enum Tx {
    Legacy(Payload),
    Eip2930(Payload),
    Eip1559(Payload),
    Eip4844(Payload),
    Eip7702(Payload),
}
#[repr(C)]
pub struct Signed {
    tx: Tx,
    signature: [u8; 65],
}
#[inline(always)]
fn variant(v: &Payload, s: &mut Writer, k: &str, f: fn(&Payload, &mut Writer) -> Status) -> Status {
    map(s, 1)?;
    key(s, k)?;
    f(v, s)
}
#[inline(always)]
fn transaction(t: &Tx, s: &mut Writer) -> Status {
    match t {
        Tx::Legacy(v) => variant(v, s, "Legacy", legacy),
        Tx::Eip2930(v) => variant(v, s, "Eip2930", tx2930),
        Tx::Eip1559(v) => variant(v, s, "Eip1559", tx1559),
        Tx::Eip4844(v) => variant(v, s, "Eip4844", tx4844),
        Tx::Eip7702(v) => variant(v, s, "Eip7702", tx7702),
    }
}
pub fn envelope(t: &Signed, s: &mut Writer) -> Status {
    header(s, 2)?;
    field(s, "signature", &t.signature, signature)?;
    field(s, "transaction", &t.tx, transaction)?;
    Ok(())
}
fn main() {
    std::hint::black_box((
        envelope as *const (),
        key as *const (),
        map as *const (),
        array as *const (),
        signature as *const (),
        legacy as *const (),
        tx2930 as *const (),
        tx1559 as *const (),
        tx4844 as *const (),
        tx7702 as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout() {
        assert_eq!(std::mem::offset_of!(Signed, signature), 0xe0);
        let t = Tx::Legacy([0; 13]);
        if let Tx::Legacy(p) = &t {
            assert_eq!(
                std::ptr::from_ref(p).addr() - std::ptr::from_ref(&t).addr(),
                0x10
            );
        }
    }

    #[test]
    fn both_modes_and_all_error_exits() {
        // Tag order from the signed envelope jump table. Leaf calls are trace events.
        let cases: [(fn(Payload) -> Tx, &str, &str); 5] = [
            (Tx::Legacy, "Legacy", "legacy"),
            (Tx::Eip2930, "Eip2930", "tx2930"),
            (Tx::Eip1559, "Eip1559", "tx1559"),
            (Tx::Eip4844, "Eip4844", "tx4844"),
            (Tx::Eip7702, "Eip7702", "tx7702"),
        ];
        for (make, variant, body) in cases {
            let tx = Signed {
                tx: make([17; 13]),
                signature: [9; 65],
            };
            for named in [false, true] {
                let mut expected = if named {
                    vec!["map:2", "signature", "sig:9", "transaction"]
                } else {
                    vec!["array:2", "sig:9"]
                };
                let last = format!("{body}:17");
                expected.extend(["map:1", variant, &last]);
                for stop in 0..=expected.len() {
                    let mut out = Trace {
                        fail_at: Some(stop),
                        ..Default::default()
                    };
                    let status = envelope(
                        &tx,
                        &mut Writer {
                            out: &mut out,
                            depth: 0,
                            human: false,
                            named,
                        },
                    );
                    assert_eq!(out.events, expected[..stop]);
                    if stop == expected.len() {
                        status.unwrap()
                    } else {
                        assert!(
                            matches!(status,Err(Error::Write(WriteError::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
                        );
                    }
                }
            }
        }
    }
}
