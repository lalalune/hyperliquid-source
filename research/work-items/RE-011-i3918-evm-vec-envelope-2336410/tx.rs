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
type Status = Result<(), Error>;

#[derive(Default)]
struct Trace {
    events: Vec<String>,
    fail_at: Option<usize>,
}
#[repr(C)]
pub struct Writer<'a> {
    bytes: Vec<u8>,
    depth: u16,
    human: bool,
    named: bool,
    out: &'a mut Trace,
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
#[inline(always)]
fn header(s: &mut Writer, n: u32) -> Status {
    if s.named {
        s.bytes.extend_from_slice(&[0x80 | n as u8]);
    } else {
        s.bytes.extend_from_slice(&[0x90 | n as u8]);
    }
    Ok(())
}
#[inline(always)]
fn field<T>(s: &mut Writer, k: &str, v: &T, f: fn(&T, &mut Writer) -> Status) -> Status {
    if s.named {
        string(s, k);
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
    s.bytes.extend_from_slice(&[0x81]);
    string(s, k);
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
    let sig = &t.signature;
    if s.named as u8 == 1 {
        string(s, "signature");
    }
    signature(sig, s)?;
    field(s, "transaction", &t.tx, transaction)?;
    Ok(())
}
fn string(s: &mut Writer, k: &str) {
    s.bytes.extend_from_slice(&[0xa0 | k.len() as u8]);
    s.bytes.extend_from_slice(k.as_bytes());
}
fn main() {
    let mut words = Vec::<u64>::new();
    words.reserve(std::hint::black_box(8));
    std::hint::black_box(words);
    std::hint::black_box((
        envelope as *const (),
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
        assert_eq!(std::mem::offset_of!(Writer, named), 0x1b);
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
        let cases: [(fn(Payload) -> Tx, &[u8], &str); 5] = [
            (Tx::Legacy, b"\xa6Legacy", "legacy:17"),
            (Tx::Eip2930, b"\xa7Eip2930", "tx2930:17"),
            (Tx::Eip1559, b"\xa7Eip1559", "tx1559:17"),
            (Tx::Eip4844, b"\xa7Eip4844", "tx4844:17"),
            (Tx::Eip7702, b"\xa7Eip7702", "tx7702:17"),
        ];
        for (make, variant, body) in cases {
            let tx = Signed {
                tx: make([17; 13]),
                signature: [9; 65],
            };
            for named in [false, true] {
                for slack in 0..=32 {
                    for stop in 0..=2 {
                        let mut out = Trace {
                            fail_at: Some(stop),
                            ..Default::default()
                        };
                        let mut bytes = Vec::with_capacity(2 + slack);
                        bytes.extend_from_slice(b"tx");
                        let mut s = Writer {
                            bytes,
                            depth: 0,
                            human: false,
                            named,
                            out: &mut out,
                        };
                        let status = envelope(&tx, &mut s);
                        let mut expected = if named {
                            b"tx\x82\xa9signature".to_vec()
                        } else {
                            b"tx\x92".to_vec()
                        };
                        if stop > 0 {
                            if named {
                                expected.extend_from_slice(b"\xabtransaction");
                            }
                            expected.push(0x81);
                            expected.extend_from_slice(variant);
                        }
                        assert_eq!(s.bytes, expected);
                        assert_eq!(out.events, ["sig:9", body][..stop]);
                        if stop == 2 {
                            status.unwrap();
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
}
