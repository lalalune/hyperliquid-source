//! RE-010 #3919. Only the byte-sequence rejection path. Fields after ctx are unreachable.
//! Context uses size stand-ins. The adapter and roots follow the MIT RE-008 CStaking probe.
#![allow(dead_code, non_snake_case)]
use failure::Error;
use serde::Deserialize;
use std::fmt;

#[derive(Deserialize)]
struct Context {
    hardfork_height: u64,
    hardfork: u64,
    height: u64,
    tx_index: Option<usize>,
    round: u64,
    time: [u64; 2],
    prev_time: [u64; 2],
    next_oid: u64,
    next_lid: u64,
    next_twap_id: u64,
    system_nonce: u64,
    use_system_nonce: bool,
    mac: u64,
}

#[derive(Deserialize)]
pub struct Locus {
    ctx: Context,
    cls: Vec<u64>,
    scl: u64,
    ftr: u64,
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
