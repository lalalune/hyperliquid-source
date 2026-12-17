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
fn chain(v: &Chain, s: &mut Writer) -> Status {
    Ok(s.emit(format!("opt:{}", v.value))?)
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
    field(s, k, v, |v, s| small(&{ *v }, s))
}

pub fn legacy(t: &Legacy, s: &mut Writer) -> Status {
    header(s, 6 + u32::from(t.chain.tag.get() != 0))?;
    if t.chain.tag.get() != 0 {
        field(s, "chainId", &t.chain, chain)?;
    }
    quantity(s, "nonce", &t.nonce)?;
    field(s, "gasPrice", &t.price, big)?;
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
    field(s, "gasPrice", &t.price, big)?;
    quantity(s, "gas", &t.gas)?;
    field(s, "to", &t.to, kind)?;
    amount(s, "value", &t.value)?;
    access(s, &t.list)?;
    input(s, "input", &t.input)?;
    Ok(())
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
    std::hint::black_box((
        legacy as *const (),
        tx2930 as *const (),
        tx1559 as *const (),
        tx4844 as *const (),
        tx7702 as *const (),
    ));
    std::hint::black_box((
        map as *const (),
        array as *const (),
        key as *const (),
        small as *const (),
        big as *const (),
        recipient as *const (),
        amount as *const (),
        access as *const (),
        input as *const (),
        chain as *const (),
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
    // Expected order and counts from fields.tsv and bodies.tsv of
    // evm-tx-rmp-struct-serializers-115, family a.
    fn check<T>(tx: &T, write: fn(&T, &mut Writer) -> Status, fields: &str) {
        let pairs: Vec<_> = fields
            .split_whitespace()
            .map(|p| p.split_once('=').unwrap())
            .collect();
        for named in [false, true] {
            let mut expected = vec![format!(
                "{}:{}",
                if named { "map" } else { "array" },
                pairs.len()
            )];
            for &(k, v) in &pairs {
                if named {
                    expected.push(k.to_owned())
                }
                expected.push(v.to_owned())
            }
            for n in 0..=expected.len() {
                let mut out = Trace {
                    fail_at: Some(n),
                    ..Default::default()
                };
                let result = write(
                    tx,
                    &mut Writer {
                        out: &mut out,
                        depth: 0,
                        human: false,
                        named,
                    },
                );
                if n == expected.len() {
                    result.unwrap()
                } else {
                    assert!(
                        matches!(result,Err(Error::Write(WriteError::Data(e))) if e.kind()==io::ErrorKind::WriteZero)
                    )
                }
                assert_eq!(out.events, expected[..n]);
            }
        }
    }
    #[test]
    fn legacy_presence() {
        let t = Legacy {
            nonce: 3,
            gas: 7,
            price: 5,
            ..Default::default()
        };
        check(
            &t,
            legacy,
            "nonce=u64:3 gasPrice=u128:5 gas=u64:7 to=kind:0 value=value:0 input=bytes:0",
        );
        for tag in [1, 2, u64::MAX] {
            t.chain.tag.set(tag);
            check(&t,legacy,"chainId=opt:0 nonce=u64:3 gasPrice=u128:5 gas=u64:7 to=kind:0 value=value:0 input=bytes:0");
        }
    }
    #[test]
    fn access_list() {
        check(&Access{chain:1,nonce:2,price:3,gas:4,..Default::default()},tx2930,"chainId=u64:1 nonce=u64:2 gasPrice=u128:3 gas=u64:4 to=kind:0 value=value:0 accessList=access:0 input=bytes:0");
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
