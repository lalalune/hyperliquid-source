#![allow(dead_code)]
use bincode_fork::*;
use std::collections::{BTreeMap, VecDeque};
include!("alloc.rs");
pub struct Address([u8; 20]);
type Digest = [u8; 32];
pub enum L1Map<K, V> {
    Small(VecDeque<(K, V)>),
    Large(BTreeMap<K, V>),
}
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}
pub struct TimeoutSignature {
    pub round: u64,
    pub signature: Signature,
}
pub struct Qc {
    pub signatures: L1Map<Address, Signature>,
    pub hardfork: (u64, u64),
    pub round: u64,
    pub parent_round: u64,
    pub committed_round: u64,
    pub block: Digest,
}
pub struct Tc {
    pub high_qc: Qc,
    pub signatures: L1Map<Address, TimeoutSignature>,
    pub round: u64,
}
pub enum Parent {
    Qc(Qc),
    Tc { tc: Tc, extra: Option<Qc> },
}
pub struct Timestamp {
    date: std::num::NonZeroI32,
    seconds: u32,
    nanos: u32,
}
pub struct Header {
    author: Address,
    transactions: Vec<Digest>,
    time: Timestamp,
    parent: Parent,
}
type D<'a> = DecoderImpl<SliceReader<'a>, Configuration>;
type R<T> = Result<T, DecodeError>;
macro_rules! boundary {
    ($name:ident,$ext:ident,$ty:ty) => {
        #[inline(never)]
        fn $name(d: &mut D) -> R<$ty> {
            extern "Rust" {
                fn $ext(d: &mut D) -> R<$ty>;
            }
            unsafe { $ext(d) }
        }
    };
}
#[inline(never)]
fn author(d: &mut D) -> R<[u8; 20]> {
    d.claim_bytes_read(20)?;
    let mut buf = [0; 20];
    d.reader.read(&mut buf)?;
    Ok(buf)
}
#[inline(never)]
fn digest_bytes(d: &mut D) -> R<Digest> {
    d.claim_bytes_read(32)?;
    let mut buf = [0; 32];
    d.reader.read(&mut buf)?;
    Ok(buf)
}
#[inline(never)]
fn digest(d: &mut D) -> R<Digest> {
    Ok(digest_bytes(d)?)
}
boundary!(time, read_time, Timestamp);
boundary!(tc, read_tc, Tc);
#[inline(never)]
#[no_mangle]
pub fn vector(d: &mut D, f: fn(&mut D) -> R<Digest>) -> R<Vec<Digest>> {
    extern "Rust" {
        fn read_vector(d: &mut D, f: fn(&mut D) -> R<Digest>) -> R<Vec<Digest>>;
    }
    unsafe { read_vector(d, f) }
}

fn parent(d: &mut D) -> R<Parent> {
    match tag(d)? {
        0 => Ok(Parent::Qc(Qc::decode(d)?)),
        1 => Ok(Parent::Tc {
            tc: tc(d)?,
            extra: Option::<Qc>::decode(d)?,
        }),
        found => Err(DecodeError::UnexpectedVariant {
            type_name: "BlockParent",
            found,
            allowed: &AllowedEnumVariants::Range { min: 0, max: 1 },
        }),
    }
}
#[no_mangle]
pub fn decode_header(d: &mut D) -> R<Header> {
    Ok(Header {
        author: address(d)?,
        transactions: vector(d, digest)?,
        time: time(d)?,
        parent: parent(d)?,
    })
}
#[inline(always)]
fn address(d: &mut D) -> R<Address> {
    Ok(Address(author(d)?))
}
fn main() {
    std::hint::black_box(decode_header as fn(&mut D) -> R<Header>);
}
#[inline(never)]
fn tag(d: &mut D) -> R<u32> {
    d.claim_bytes_read(4)?;
    let lead = u8_raw(d)?;
    let mut bytes = [0; 4];
    match lead {
        0..=250 => return Ok(lead as u32),
        251 => d.reader.read(&mut bytes[..2])?,
        252 => d.reader.read(&mut bytes)?,
        x => {
            return Err(DecodeError::InvalidIntegerType {
                expected: IntegerType::U32,
                found: match x {
                    253 => IntegerType::U64,
                    254 => IntegerType::U128,
                    _ => IntegerType::Reserved,
                },
            })
        }
    }
    Ok(u32::from_le_bytes(bytes))
}
fn u8_raw(d: &mut D) -> R<u8> {
    let mut b = [0];
    d.reader.read(&mut b)?;
    Ok(b[0])
}
// The map reader and integer/array primitives are compile-only call boundaries.
impl Decode for Qc {
    const OPT_NAME: &'static str = "core::option::Option<node::consensus::types::Qc>";
    #[inline(never)]
    fn decode<T: Reader>(d: &mut DecoderImpl<T, Configuration>) -> R<Self> {
        #[inline(never)]
        fn round(d: *mut ()) -> R<u64> {
            extern "Rust" {
                fn read_round(d: *mut ()) -> R<u64>;
            }
            unsafe { read_round(d) }
        }
        #[inline(never)]
        fn block(d: *mut ()) -> R<Digest> {
            extern "Rust" {
                fn read_block(d: *mut ()) -> R<Digest>;
            }
            unsafe { read_block(d) }
        }
        #[inline(never)]
        fn signatures(d: *mut ()) -> R<L1Map<Address, Signature>> {
            extern "Rust" {
                fn read_signatures(d: *mut ()) -> R<L1Map<Address, Signature>>;
            }
            unsafe { read_signatures(d) }
        }
        let p = std::ptr::from_mut(d).cast();
        {
            Ok(Self {
                hardfork: (round(p)?, round(p)?),
                round: round(p)?,
                parent_round: round(p)?,
                committed_round: round(p)?,
                block: block(p)?,
                signatures: signatures(p)?,
            })
        }
    }
}
