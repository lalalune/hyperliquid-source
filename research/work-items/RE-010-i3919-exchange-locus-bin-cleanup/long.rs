//! RE-010 #3919. Only the byte-sequence rejection path. Later branches are compiler output.
//! Context uses size stand-ins. The adapter and roots follow the MIT RE-008 CStaking probe.
#![allow(dead_code, non_snake_case)]
use failure::Error;
use serde::Deserialize;
use std::fmt;

#[derive(Deserialize)]
struct ClsItem {
    field0: Vec<u64>,
    field1: Vec<u64>,
    field2: Vec<u64>,
    field3: Vec<u64>,
    field4: Vec<u64>,
    field5: Vec<u64>,
    field6: Vec<u64>,
    field7: Vec<u64>,

    rest: [[u64; 3]; 32],
    aux: [u64; 32],
    end: [u64; 10],
}

#[derive(Deserialize)]
struct SpotClearinghouse {
    first: Option<usize>,
    data: [[u64; 4]; 30],
    next: [[u64; 4]; 17],
}
const _: () = assert!(std::mem::size_of::<ClsItem>() == 0x510);
const _: () = assert!(std::mem::size_of::<SpotClearinghouse>() == 0x5f0);

#[derive(Deserialize)]
#[serde(rename = "Context")]
struct InnerContext {
    tx_index: Option<usize>,
    rest: [u64; 14],
}
#[derive(Deserialize)]
#[serde(rename = "Clearinghouses")]
struct InnerClearinghouses(Vec<ClsItem>);
#[derive(Deserialize)]
pub struct Locus {
    ctx: Context,
    cls: Clearinghouses,
    scl: SpotClearinghouse,
    ftr: Option<usize>,
    ust: u64,
    chn: bool,
    pdl: bool,
    uaR: u64,
    blp: u64,
    qus: u64,
    ctr: u64,
    uac: u64,
    vlt: u64,
    hcm: u64,
    pmu: u64,
    msc: u64,
}

const _: () = assert!(std::mem::size_of::<Context>() == 128);

type Input<'a> =
    serde::de::value::SeqDeserializer<std::iter::Copied<std::slice::Iter<'a, u8>>, Error>;
#[inline(never)]
fn read_seq(s: Input<'_>) -> Result<Locus, Error> {
    Locus::deserialize(serde::de::value::SeqAccessDeserializer::new(s))
}
#[unsafe(no_mangle)]
pub fn parse(data: &[u8]) -> Result<Locus, Error> {
    read_seq(Input::new(data.iter().copied()))
}
#[unsafe(no_mangle)]
pub fn wrong_length(count: usize, expected: &dyn serde::de::Expected) -> Error {
    serde::de::Error::invalid_length(count, expected)
}
#[unsafe(no_mangle)]
pub fn describe(msg: fmt::Arguments<'_>) -> Error {
    serde::de::Error::custom(msg)
}

// Only the byte path is in scope. Both visitors use serde's default visit_u8.
struct Context(InnerContext);
impl<'de> Deserialize<'de> for Context {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Expected;
        impl<'de> serde::de::Visitor<'de> for Expected {
            type Value = Context;
            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("struct Context")
            }
        }
        d.deserialize_struct("Context", &[], Expected)
    }
}

struct Clearinghouses(InnerClearinghouses);
impl<'de> Deserialize<'de> for Clearinghouses {
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Expected;
        impl<'de> serde::de::Visitor<'de> for Expected {
            type Value = Clearinghouses;
            fn expecting(&self, fmt: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt.write_str("tuple struct Clearinghouses")
            }
        }
        d.deserialize_newtype_struct("Clearinghouses", Expected)
    }
}
