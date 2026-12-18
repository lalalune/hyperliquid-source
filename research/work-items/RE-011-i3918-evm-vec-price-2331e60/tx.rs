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
        s.bytes.extend_from_slice(&[0x80 | n as u8]);
    } else {
        s.bytes.extend_from_slice(&[0x90 | n as u8]);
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
fn small(v: &u64, s: &mut Writer) -> Status {
    Ok(s.emit(format!("u64:{v}"))?)
}
#[inline(never)]
fn big(v: &u128, s: &mut Writer) -> Status {
    Ok(s.emit(format!("u128:{v}"))?)
}
#[inline(never)]
fn kind(v: &[u8; 21], s: &mut Writer) -> Status {
    Ok(s.emit(format!("kind:{}", v[0]))?)
}
#[inline(never)]
fn amount(s: &mut Writer, k: &str, v: &[u64; 4]) -> Status {
    if s.named {
        key(s, k)?;
    }
    Ok(s.emit(format!("value:{}", v[0]))?)
}
#[inline(never)]
fn access(s: &mut Writer, v: &[u64; 3]) -> Status {
    if s.named {
        key(s, "accessList")?;
    }
    Ok(s.emit(format!("access:{}", v[0]))?)
}
#[inline(never)]
fn input(s: &mut Writer, k: &str, v: &[u8; 32]) -> Status {
    if s.named {
        key(s, k)?;
    }
    Ok(s.emit(format!("bytes:{}", v[0]))?)
}

// C layout models only the observed field offsets. Opaque values stand in for
// the Bytes, list, and transaction-kind objects passed by reference.
#[repr(C)]
#[derive(Default, Debug)]
pub struct Chain {
    tag: std::cell::Cell<u64>,
    value: u64,
}
#[repr(C)]
#[derive(Default)]
pub struct Legacy {
    chain: Chain,
    input: [u8; 32],
    price: u128,
    value: [u64; 4],
    nonce: u64,
    gas: u64,
    to: [u8; 21],
}
#[repr(C)]
#[derive(Default)]
pub struct Access {
    value: [u64; 4],
    input: [u8; 32],
    price: u128,
    chain: u64,
    nonce: u64,
    gas: u64,
    list: [u64; 3],
    to: [u8; 21],
}
#[inline(always)]
fn quantity(s: &mut Writer, k: &str, v: &u64) -> Status {
    name(s, k);
    small(&{ *v }, s)
}
fn name(s: &mut Writer, k: &str) {
    if s.named {
        fn pair(out: &mut Vec<u8>, k: &str) {
            out.extend_from_slice(&[0xa0 | k.len() as u8]);
            out.extend_from_slice(k.as_bytes());
        }
        pair(&mut s.bytes, k);
    }
}

pub fn legacy(t: &Legacy, s: &mut Writer) -> Status {
    let n = 6 + u32::from(t.chain.tag.get() != 0);
    if s.named {
        map(s, n)?;
    } else {
        array(s, n)?;
    }
    if t.chain.tag.get() != 0 {
        let named = s.named;
        name(s, "chainId");
        let present = if named {
            t.chain.tag.get() as u8 != 0
        } else {
            t.chain.tag.get() != 0
        };
        if present {
            small(&{ t.chain.value }, s)?;
        } else {
            s.bytes.extend_from_slice(&[0xc0]);
        }
    }
    quantity(s, "nonce", &t.nonce)?;
    let price = &t.price;
    name(s, "gasPrice");
    big(price, s)?;
    quantity(s, "gas", &t.gas)?;
    field(s, "to", &t.to, kind)?;
    amount(s, "value", &t.value)?;
    input(s, "input", &t.input)?;
    Ok(())
}
pub fn tx2930(t: &Access, s: &mut Writer) -> Status {
    header(s, 8)?;
    quantity(s, "chainId", &t.chain)?;
    quantity(s, "nonce", &t.nonce)?;
    let price = &t.price;
    name(s, "gasPrice");
    big(price, s)?;
    field(s, "gas", &t.gas, |v, s| small(&{ *v }, s))?;
    field(s, "to", &t.to, kind)?;
    amount(s, "value", &t.value)?;
    access(s, &t.list)?;
    input(s, "input", &t.input)?;
    Ok(())
}
// Keep public entry points and helper ABIs observable in the object build.
fn main() {
    let mut words = Vec::<u64>::new();
    words.reserve(std::hint::black_box(8));
    std::hint::black_box(words);
    std::hint::black_box((legacy as *const (), tx2930 as *const ()));
    std::hint::black_box((
        map as *const (),
        array as *const (),
        key as *const (),
        small as *const (),
        big as *const (),
        amount as *const (),
        access as *const (),
        input as *const (),
        kind as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    fn check<T>(t: &T, f: fn(&T, &mut Writer) -> Status, named: bool, inline: &[u8], events: &str) {
        let expected: Vec<_> = events.split_whitespace().collect();
        for cap in [0, 1, 7, 8, 9, 14, 16, 24, 64] {
            for fail in 0..=expected.len() {
                let mut out = Trace {
                    fail_at: Some(fail),
                    ..Default::default()
                };
                let mut s = Writer {
                    out: &mut out,
                    bytes: Vec::with_capacity(cap),
                    depth: 0,
                    human: false,
                    named,
                };
                let result = f(t, &mut s);
                if fail == expected.len() {
                    result.unwrap();
                    assert_eq!(s.bytes, inline);
                } else {
                    assert!(
                        matches!(result,Err(Error::Write(WriteError::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
                    );
                    assert!(inline.starts_with(&s.bytes));
                    if fail == 0 && events.starts_with("map:")
                        || fail == 0 && events.starts_with("array:")
                    {
                        assert!(s.bytes.is_empty());
                    }
                }
                assert_eq!(out.events, expected[..fail]);
            }
        }
    }

    #[test]
    fn legacy_absent_and_present() {
        let mut t = Legacy {
            nonce: 2,
            price: 3,
            gas: 4,
            ..Default::default()
        };
        t.chain.value = 1;
        check(
            &t,
            legacy,
            true,
            b"\xa5nonce\xa8gasPrice\xa3gas",
            "map:6 u64:2 u128:3 u64:4 to kind:0 value value:0 input bytes:0",
        );
        check(
            &t,
            legacy,
            false,
            b"",
            "array:6 u64:2 u128:3 u64:4 kind:0 value:0 bytes:0",
        );
        for tag in [1, 2, u64::MAX] {
            t.chain.tag.set(tag);
            check(
                &t,
                legacy,
                true,
                b"\xa7chainId\xa5nonce\xa8gasPrice\xa3gas",
                "map:7 u64:1 u64:2 u128:3 u64:4 to kind:0 value value:0 input bytes:0",
            );
            check(
                &t,
                legacy,
                false,
                b"",
                "array:7 u64:1 u64:2 u128:3 u64:4 kind:0 value:0 bytes:0",
            );
        }
    }

    #[test]
    fn noncanonical_tag_with_zero_low_byte() {
        let t = Legacy {
            chain: Chain {
                tag: 256.into(),
                value: 7,
            },
            ..Default::default()
        };
        check(
            &t,
            legacy,
            true,
            b"\xa7chainId\xc0\xa5nonce\xa8gasPrice\xa3gas",
            "map:7 u64:0 u128:0 u64:0 to kind:0 value value:0 input bytes:0",
        );
        check(
            &t,
            legacy,
            false,
            b"",
            "array:7 u64:7 u64:0 u128:0 u64:0 kind:0 value:0 bytes:0",
        );
    }

    #[test]
    fn price_and_access_list() {
        let t = Access {
            chain: 1,
            nonce: 2,
            price: 3,
            gas: 4,
            list: [5; 3],
            ..Default::default()
        };
        check(&t,tx2930,true,b"\x88\xa7chainId\xa5nonce\xa8gasPrice","u64:1 u64:2 u128:3 gas u64:4 to kind:0 value value:0 accessList access:5 input bytes:0");
        check(
            &t,
            tx2930,
            false,
            b"\x98",
            "u64:1 u64:2 u128:3 u64:4 kind:0 value:0 access:5 bytes:0",
        );
    }
}
