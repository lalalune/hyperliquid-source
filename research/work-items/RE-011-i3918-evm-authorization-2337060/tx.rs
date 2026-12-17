#![forbid(unsafe_code)]
//! Signed authorization field dispatch. The sink records calls at the leaf-codec boundary.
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
    Uint(u8),
}
type Status = Result<(), Error>;

#[derive(Default)]
struct Trace {
    events: Vec<String>,
    fail_at: Option<usize>,
}

#[repr(C)]
struct Writer<B, T> {
    buffer: B,
    depth: u16,
    human: bool,
    named: bool,
    trace: T,
}
type Stream<'a> = Writer<&'a mut Trace, ()>;
type Packed<'a> = Writer<Vec<u8>, &'a mut Trace>;
trait Sink {
    fn out(&mut self) -> &mut Trace;
}
impl Sink for Stream<'_> {
    fn out(&mut self) -> &mut Trace {
        self.buffer
    }
}
impl Sink for Packed<'_> {
    fn out(&mut self) -> &mut Trace {
        self.trace
    }
}
impl<B, T> Writer<B, T>
where
    Self: Sink,
{
    fn emit(&mut self, event: String) -> Result<(), WriteError> {
        // Keep writes through the external serializer opaque to the dispatcher.
        std::hint::black_box(&mut *self);
        let out = self.out();
        if out.fail_at == Some(out.events.len()) {
            return Err(std::hint::black_box(WriteError::Data(
                io::ErrorKind::WriteZero.into(),
            )));
        }
        out.events.push(event);
        Ok(())
    }
}
#[inline(never)]
fn map(s: &mut Stream, n: u32) -> Result<Marker, WriteError> {
    s.emit(format!("map:{n}"))?;
    Ok(Marker::Map(n as u8))
}
#[inline(never)]
fn array(s: &mut Stream, n: u32) -> Result<Marker, WriteError> {
    s.emit(format!("array:{n}"))?;
    Ok(Marker::Array(n as u8))
}
#[inline(always)]
fn header(s: &mut Stream, n: u32) -> Status {
    if s.named {
        map(s, n)?;
    } else {
        array(s, n)?;
    }
    Ok(())
}
#[inline(always)]
fn packed_header(s: &mut Packed, n: u32) -> Status {
    if s.named {
        s.buffer.extend_from_slice(&[0x80 | n as u8]);
    } else {
        s.buffer.extend_from_slice(&[0x90 | n as u8]);
    }
    Ok(())
}
fn name(s: &mut Packed, k: &str) {
    if s.named as u8 == 1 {
        fn pair(out: &mut Vec<u8>, k: &str) {
            out.extend_from_slice(&[0xa0 | k.len() as u8]);
            out.extend_from_slice(k.as_bytes());
        }
        pair(&mut s.buffer, k);
    }
}

#[inline(never)]
fn key<B, T>(s: &mut Writer<B, T>, k: &str) -> Result<(), WriteError>
where
    Writer<B, T>: Sink,
{
    s.emit(k.into())
}
#[inline(never)]
fn small<B, T>(v: &u64, s: &mut Writer<B, T>) -> Status
where
    Writer<B, T>: Sink,
{
    Ok(s.emit(format!("u64:{v}"))?)
}
#[inline(never)]
fn address<B, T>(v: &[u8; 20], s: &mut Writer<B, T>) -> Status
where
    Writer<B, T>: Sink,
{
    Ok(s.emit(format!("addr:{}", v[0]))?)
}
#[inline(never)]
fn amount<B, T>(s: &mut Writer<B, T>, k: &str, v: &[u64; 4]) -> Status
where
    Writer<B, T>: Sink,
{
    if s.named {
        key(s, k)?;
    }
    Ok(s.emit(format!("value:{}", v[0]))?)
}

#[inline(never)]
fn word<B, T>(v: &[u64; 4], s: &mut Writer<B, T>) -> Status
where
    Writer<B, T>: Sink,
{
    Ok(s.emit(format!("word:{}", v[0]))?)
}
#[inline(never)]
fn uint<B, T>(s: &mut Writer<B, T>, v: u64) -> Result<Marker, WriteError>
where
    Writer<B, T>: Sink,
{
    s.emit(format!("uint:{v}"))?;
    Ok(Marker::Uint(v as u8))
}
#[repr(C)]
struct Authorization {
    chain: [u64; 4],
    r: [u64; 4],
    s: [u64; 4],
    nonce: u64,
    address: [u8; 20],
    parity: u8,
}
#[inline(always)]
fn field<B, T, V>(
    s: &mut Writer<B, T>,
    k: &str,
    v: &V,
    f: fn(&V, &mut Writer<B, T>) -> Status,
) -> Status
where
    Writer<B, T>: Sink,
{
    if s.named as u8 == 1 {
        key(s, k)?;
    }
    f(v, s)
}
#[inline(always)]
fn parity<B, T>(s: &mut Writer<B, T>, v: u8) -> Status
where
    Writer<B, T>: Sink,
{
    if s.named as u8 == 1 {
        key(s, "yParity")?;
    }
    uint(s, v as u64)?;
    Ok(())
}
#[inline(always)]
fn nonce(s: &mut Stream, v: &u64) -> Status {
    if s.named as u8 == 1 {
        key(s, "nonce")?;
    }
    small(&{ *v }, s)
}
fn auth(t: &Authorization, s: &mut Stream) -> Status {
    header(s, 6)?;
    field(s, "chainId", &t.chain, word)?;
    field(s, "address", &t.address, address)?;
    nonce(s, &t.nonce)?;
    parity(s, t.parity)?;
    field(s, "r", &t.r, word)?;
    amount(s, "s", &t.s)?;
    Ok(())
}
fn packed(t: &Authorization, s: &mut Packed) -> Status {
    packed_header(s, 6)?;
    name(s, "chainId");
    word(&t.chain, s)?;
    let address_ref = &t.address;
    name(s, "address");
    address(address_ref, s)?;
    name(s, "nonce");
    small(&{ t.nonce }, s)?;
    parity(s, t.parity)?;
    field(s, "r", &t.r, word)?;
    amount(s, "s", &t.s)?;
    Ok(())
}

fn main() {
    use std::hint::black_box;
    let mut words = Vec::<u64>::new();
    words.reserve(black_box(8));
    black_box(words);
    black_box((
        auth as *const (),
        packed as *const (),
        map as *const (),
        array as *const (),
    ));
    macro_rules! retain {
        ($(($ty:ty,$tail:ty)),+) => { $(black_box((
            key::<$ty,$tail> as *const (),word::<$ty,$tail> as *const (),address::<$ty,$tail> as *const (),
            small::<$ty,$tail> as *const (),uint::<$ty,$tail> as *const (),amount::<$ty,$tail> as *const ()
        ));)+ };
    }
    retain!((&mut Trace, ()), (Vec<u8>, &mut Trace));
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(offset_of!(Stream, named), 11);
        assert_eq!(offset_of!(Packed, named), 27);
        assert_eq!(offset_of!(Authorization, r), 32);
        assert_eq!(offset_of!(Authorization, s), 64);
        assert_eq!(offset_of!(Authorization, nonce), 96);
        assert_eq!(offset_of!(Authorization, address), 104);
        assert_eq!(offset_of!(Authorization, parity), 124);
        assert_eq!(size_of::<Authorization>(), 128);
    }

    fn sample(parity: u8) -> Authorization {
        Authorization {
            chain: [1; 4],
            r: [2; 4],
            s: [3; 4],
            nonce: u64::MAX,
            address: [4; 20],
            parity,
        }
    }

    fn check(result: Status, out: Trace, expected: &[&str], stop: usize) {
        assert_eq!(out.events, expected[..stop]);
        if stop == expected.len() {
            result.unwrap();
        } else {
            assert!(
                matches!(result,Err(Error::Write(WriteError::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
            );
        }
    }

    #[test]
    fn stream_fields_and_errors() {
        for p in [0, 1, 255] {
            let item = sample(p);
            let parity = format!("uint:{p}");
            for named in [true, false] {
                let expected = if named {
                    vec![
                        "map:6",
                        "chainId",
                        "word:1",
                        "address",
                        "addr:4",
                        "nonce",
                        "u64:18446744073709551615",
                        "yParity",
                        &parity,
                        "r",
                        "word:2",
                        "s",
                        "value:3",
                    ]
                } else {
                    vec![
                        "array:6",
                        "word:1",
                        "addr:4",
                        "u64:18446744073709551615",
                        &parity,
                        "word:2",
                        "value:3",
                    ]
                };
                for stop in 0..=expected.len() {
                    let mut out = Trace {
                        fail_at: Some(stop),
                        ..Default::default()
                    };
                    let mut s = Writer {
                        buffer: &mut out,
                        depth: 0,
                        human: false,
                        named,
                        trace: (),
                    };
                    check(auth(&item, &mut s), out, &expected, stop);
                }
            }
        }
    }

    #[test]
    fn packed_keys_capacity_and_errors() {
        for p in [0, 1, 255] {
            let item = sample(p);
            let parity = format!("uint:{p}");
            for named in [true, false] {
                let mut expected = vec!["word:1", "addr:4", "u64:18446744073709551615"];
                if named {
                    expected.extend(["yParity", &parity, "r", "word:2", "s", "value:3"]);
                } else {
                    expected.extend([parity.as_str(), "word:2", "value:3"]);
                }
                for stop in 0..=expected.len() {
                    for slack in 0..=24 {
                        let mut out = Trace {
                            fail_at: Some(stop),
                            ..Default::default()
                        };
                        let mut buffer = Vec::with_capacity(2 + slack);
                        buffer.extend_from_slice(b"ok");
                        let mut s = Writer {
                            buffer,
                            depth: 0,
                            human: false,
                            named,
                            trace: &mut out,
                        };
                        let result = packed(&item, &mut s);
                        let mut prefix = b"ok".to_vec();
                        prefix.push(if named { 0x86 } else { 0x96 });
                        if named {
                            prefix.extend_from_slice(b"\xa7chainId");
                            if stop >= 1 {
                                prefix.extend_from_slice(b"\xa7address");
                            }
                            if stop >= 2 {
                                prefix.extend_from_slice(b"\xa5nonce");
                            }
                        }
                        assert_eq!(s.buffer, prefix);
                        check(result, out, &expected, stop);
                    }
                }
            }
        }
    }
}
