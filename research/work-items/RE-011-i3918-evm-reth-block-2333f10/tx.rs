#![forbid(unsafe_code)]
//! Sealed block dispatch. The sink records calls at the leaf-codec boundary.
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
fn hash(v: &[u8; 32], s: &mut Writer) -> Status {
    Ok(s.emit(format!("hash:{}", v[0]))?)
}
#[inline(never)]
fn details(v: &[u8; 768], s: &mut Writer) -> Status {
    Ok(s.emit(format!("header:{}", v[0]))?)
}
type List = [u64; 3];
#[repr(C)]
struct Sealed {
    contents: [u8; 768],
    hash: [u8; 32],
}
#[repr(C)]
struct Body {
    transactions: List,
    ommers: List,
    withdrawals: Option<Vec<u64>>,
}
#[repr(C)]
struct Block {
    header: Sealed,
    body: Body,
}
#[inline(never)]
fn start<'a, 'b>(s: &'a mut Writer<'b>, k: &str, n: usize) -> Result<&'a mut Writer<'b>, Error> {
    s.emit(format!("{k}:{n}"))?;
    Ok(s)
}
#[inline(never)]
fn txs(s: &mut Writer, v: &List) -> Status {
    Ok(s.emit(format!("txs:{}", v[0]))?)
}
#[inline(never)]
fn ommers(s: &mut Writer, v: &List) -> Status {
    Ok(s.emit(format!("ommers:{}", v[0]))?)
}
#[inline(never)]
fn none(s: &mut Writer) -> Status {
    Ok(s.emit("nil".into())?)
}
#[inline(never)]
fn some(s: &mut Writer, k: &str, v: &Vec<u64>) -> Status {
    Ok(s.emit(format!("{k}:{}", v.len()))?)
}
#[inline(always)]
fn sealed(h: &Sealed, s: &mut Writer) -> Status {
    header(s, 2)?;
    if s.named as u8 == 1 {
        key(s, "hash")?;
    }
    hash(&h.hash, s)?;
    if s.named as u8 == 1 {
        key(s, "header")?;
    }
    details(&h.contents, s)?;
    Ok(())
}
fn body(b: &Body, s: &mut Writer) -> Status {
    let s = start(s, "BlockBodyWire", 3)?;
    list(s, "transactions", &b.transactions, txs)?;
    list(s, "ommers", &b.ommers, ommers)?;
    field(s, "withdrawals", &b.withdrawals, withdrawals)?;
    Ok(())
}
fn block(b: &Block, s: &mut Writer) -> Status {
    header(s, 2)?;
    field(s, "header", &b.header, sealed)?;
    field(s, "body", &b.body, body)?;
    Ok(())
}
fn main() {
    std::hint::black_box((
        block as *const (),
        key as *const (),
        map as *const (),
        array as *const (),
        hash as *const (),
        details as *const (),
        start as *const (),
        txs as *const (),
        ommers as *const (),
        none as *const (),
        some as *const (),
    ));
}

#[inline(always)]
fn withdrawals(v: &Option<Vec<u64>>, s: &mut Writer) -> Status {
    match v {
        Some(v) => some(s, "Withdrawals", v),
        None => none(s),
    }
}
#[inline(always)]
fn list(s: &mut Writer, k: &str, v: &List, f: fn(&mut Writer, &List) -> Status) -> Status {
    if s.named as u8 == 1 {
        key(s, k)?;
    }
    f(s, v)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Sealed, hash), 0x300);
        assert_eq!(offset_of!(Block, body), 0x320);
        assert_eq!(offset_of!(Body, ommers), 0x18);
        assert_eq!(offset_of!(Body, withdrawals), 0x30);
        assert_eq!(size_of::<Block>(), 0x368);
    }

    #[test]
    fn both_modes_and_all_exits() {
        for (withdrawals, last) in [
            (None, "nil"),
            (Some(vec![]), "Withdrawals:0"),
            (Some(vec![0, 1]), "Withdrawals:2"),
        ] {
            let b = Block {
                header: Sealed {
                    contents: [3; 768],
                    hash: [7; 32],
                },
                body: Body {
                    transactions: [6; 3],
                    ommers: [8; 3],
                    withdrawals,
                },
            };
            for named in [false, true] {
                let expected = if named {
                    vec![
                        "map:2",
                        "header",
                        "map:2",
                        "hash",
                        "hash:7",
                        "header",
                        "header:3",
                        "body",
                        "BlockBodyWire:3",
                        "transactions",
                        "txs:6",
                        "ommers",
                        "ommers:8",
                        "withdrawals",
                        last,
                    ]
                } else {
                    vec![
                        "array:2",
                        "array:2",
                        "hash:7",
                        "header:3",
                        "BlockBodyWire:3",
                        "txs:6",
                        "ommers:8",
                        last,
                    ]
                };
                for stop in 0..=expected.len() {
                    let mut out = Trace {
                        fail_at: Some(stop),
                        ..Default::default()
                    };
                    let result = block(
                        &b,
                        &mut Writer {
                            out: &mut out,
                            depth: 0,
                            human: false,
                            named,
                        },
                    );
                    assert_eq!(out.events, expected[..stop]);
                    if stop == expected.len() {
                        result.unwrap();
                    } else {
                        assert!(
                            matches!(result,Err(Error::Write(WriteError::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
                        );
                    }
                }
            }
        }
    }
}
