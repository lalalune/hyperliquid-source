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
fn address(v: &[u8; 20], s: &mut Writer) -> Status {
    Ok(s.emit(format!("addr:{}", v[0]))?)
}
#[inline(never)]
fn recipient(s: &mut Writer, v: &[u8; 21]) -> Status {
    field(s, "to", v, kind)
}
#[inline(never)]
fn destination(s: &mut Writer, v: &[u8; 20]) -> Status {
    field(s, "to", v, address)
}
#[inline(never)]
fn blob_fee(s: &mut Writer, v: &u128) -> Status {
    field(s, "maxFeePerBlobGas", v, big)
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
fn hashes(s: &mut Writer, v: &[u64; 3]) -> Status {
    if s.named {
        key(s, "blobVersionedHashes")?;
    }
    Ok(s.emit(format!("hashes:{}", v[0]))?)
}
#[inline(never)]
fn authorizations(s: &mut Writer, v: &[u64; 3]) -> Status {
    if s.named {
        key(s, "authorizationList")?;
    }
    Ok(s.emit(format!("auth:{}", v[0]))?)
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
#[derive(Default)]
pub struct Dynamic {
    value: [u64; 4],
    input: [u8; 32],
    fee: u128,
    tip: u128,
    chain: u64,
    nonce: u64,
    gas: u64,
    list: [u64; 3],
    to: [u8; 21],
}
#[repr(C)]
#[derive(Default)]
pub struct Blob {
    value: [u64; 4],
    input: [u8; 32],
    fee: u128,
    tip: u128,
    blob_fee: u128,
    chain: u64,
    nonce: u64,
    gas: u64,
    list: [u64; 3],
    hashes: [u64; 3],
    to: [u8; 20],
}
#[repr(C)]
#[derive(Default)]
pub struct Delegated {
    value: [u64; 4],
    input: [u8; 32],
    fee: u128,
    tip: u128,
    chain: u64,
    nonce: u64,
    gas: u64,
    list: [u64; 3],
    auth: [u64; 3],
    to: [u8; 20],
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

macro_rules! dynamic_fields {
    ($s:ident,$t:ident) => {
        quantity($s, "chainId", &$t.chain)?;
        quantity($s, "nonce", &$t.nonce)?;
        quantity($s, "gas", &$t.gas)?;
        field($s, "maxFeePerGas", &$t.fee, big)?;
        field($s, "maxPriorityFeePerGas", &$t.tip, big)?;
    };
}
pub fn tx1559(t: &Dynamic, s: &mut Writer) -> Status {
    header(s, 9)?;
    dynamic_fields!(s, t);
    recipient(s, &t.to)?;
    amount(s, "value", &t.value)?;
    access(s, &t.list)?;
    input(s, "input", &t.input)?;
    Ok(())
}
pub fn tx4844(t: &Blob, s: &mut Writer) -> Status {
    header(s, 11)?;
    dynamic_fields!(s, t);
    destination(s, &t.to)?;
    amount(s, "value", &t.value)?;
    access(s, &t.list)?;
    hashes(s, &t.hashes)?;
    blob_fee(s, &t.blob_fee)?;
    input(s, "input", &t.input)?;
    Ok(())
}
pub fn tx7702(t: &Delegated, s: &mut Writer) -> Status {
    header(s, 10)?;
    dynamic_fields!(s, t);
    destination(s, &t.to)?;
    amount(s, "value", &t.value)?;
    access(s, &t.list)?;
    authorizations(s, &t.auth)?;
    input(s, "input", &t.input)?;
    Ok(())
}

// Keep public entry points and helper ABIs observable in the object build.
fn main() {
    let mut words = Vec::<u64>::new();
    words.reserve(std::hint::black_box(8));
    std::hint::black_box(words);
    std::hint::black_box((
        tx1559 as *const (),
        tx4844 as *const (),
        tx7702 as *const (),
    ));
    std::hint::black_box((
        key as *const (),
        small as *const (),
        big as *const (),
        recipient as *const (),
        amount as *const (),
        access as *const (),
        input as *const (),
        kind as *const (),
        destination as *const (),
        hashes as *const (),
        blob_fee as *const (),
        authorizations as *const (),
        address as *const (),
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    // Header and three short keys are inlined. The other keys cross the
    // recording boundary alongside the values. Fail each such call in turn.
    fn check<T>(tx: &T, write: fn(&T, &mut Writer) -> Status, fields: &str) {
        let pairs: Vec<_> = fields
            .split_whitespace()
            .map(|p| p.split_once('=').unwrap())
            .collect();
        for named in [false, true] {
            let mut events = Vec::new();
            for (i, &(k, v)) in pairs.iter().enumerate() {
                if named && i >= 3 {
                    events.push(k.to_owned());
                }
                events.push(v.to_owned());
            }
            for n in 0..=events.len() {
                let mut expected =
                    vec![0x42, (if named { 0x80 } else { 0x90 }) | pairs.len() as u8];
                if named {
                    for key in [b"\xa7chainId" as &[u8], b"\xa5nonce", b"\xa3gas"]
                        .iter()
                        .take(n + 1)
                    {
                        expected.extend_from_slice(key);
                    }
                }
                for cap in [1, 2, 3, 9, 10, 16, 20, 21, 64] {
                    let mut out = Trace {
                        fail_at: Some(n),
                        ..Default::default()
                    };
                    let mut s = Writer {
                        out: &mut out,
                        bytes: Vec::with_capacity(cap),
                        depth: 0,
                        human: false,
                        named,
                    };
                    s.bytes.push(0x42);
                    let result = write(tx, &mut s);
                    if n == events.len() {
                        result.unwrap()
                    } else {
                        assert!(
                            matches!(result,Err(Error::Write(WriteError::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
                        );
                    }
                    assert_eq!(s.bytes, expected);
                    assert_eq!(out.events, events[..n]);
                }
            }
        }
    }
    #[test]
    fn dynamic_fee() {
        check(&Dynamic{chain:1,nonce:2,gas:3,fee:4,tip:5,..Default::default()},tx1559,"chainId=u64:1 nonce=u64:2 gas=u64:3 maxFeePerGas=u128:4 maxPriorityFeePerGas=u128:5 to=kind:0 value=value:0 accessList=access:0 input=bytes:0");
    }
    #[test]
    fn blobs() {
        check(&Blob{list:[3;3],hashes:[4;3],blob_fee:u128::MAX,..Default::default()},tx4844,"chainId=u64:0 nonce=u64:0 gas=u64:0 maxFeePerGas=u128:0 maxPriorityFeePerGas=u128:0 to=addr:0 value=value:0 accessList=access:3 blobVersionedHashes=hashes:4 maxFeePerBlobGas=u128:340282366920938463463374607431768211455 input=bytes:0");
    }
    #[test]
    fn delegation() {
        check(&Delegated{list:[3;3],auth:[4;3],gas:u64::MAX,..Default::default()},tx7702,"chainId=u64:0 nonce=u64:0 gas=u64:18446744073709551615 maxFeePerGas=u128:0 maxPriorityFeePerGas=u128:0 to=addr:0 value=value:0 accessList=access:3 authorizationList=auth:4 input=bytes:0");
    }
}
