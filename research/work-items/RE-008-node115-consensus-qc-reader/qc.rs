//! Independent whole-caller comparison for node #115. The supporting decoder
//! declarations and limb module are pinned by replay_qc.py.
#![forbid(unsafe_code)]
use bincode_fork::{
    decode_u8_array, Configuration, Decode, DecodeError, DecoderImpl, Reader, SliceReader,
};
use std::collections::{BTreeMap, VecDeque};

mod limbs;
type Decoder<'a> = DecoderImpl<SliceReader<'a>, Configuration>;
type Address = [u8; 20];

#[derive(Debug)]
#[repr(C)]
pub struct Signature {
    pub r: [u64; 4],
    pub s: [u64; 4],
    pub v: u8,
}

#[derive(Debug)]
pub enum Votes {
    Ring(VecDeque<(Address, Signature)>),
    Tree(BTreeMap<Address, Signature>),
}

#[derive(Debug)]
pub struct Qc {
    pub pair: (u64, u64),
    pub f30: u64,
    pub f38: u64,
    pub f40: u64,
    pub hash: [u8; 32],
    pub sigs: Votes,
}

#[inline(never)]
fn signature(d: &mut Decoder<'_>) -> Result<Signature, DecodeError> {
    let r = limbs::decode(d)?;
    let s = limbs::decode(d)?;
    d.claim_bytes_read(1)?;
    let mut v = [0];
    d.reader.read(&mut v)?;
    Ok(Signature { r, s, v: v[0] })
}

#[inline(never)]
fn row(d: &mut Decoder<'_>) -> Result<(Address, Signature), DecodeError> {
    d.claim_bytes_read(20)?;
    let mut address = [0; 20];
    d.reader.read(&mut address)?;
    Ok((address, signature(d)?))
}

#[inline(never)]
fn votes(d: &mut Decoder<'_>) -> Result<Votes, DecodeError> {
    let count = u64::decode(d)? as usize;
    let stride = std::mem::size_of::<(Address, Signature)>();
    if d.config.limit().is_some() {
        d.claim_bytes_read(
            count
                .checked_mul(stride)
                .ok_or(DecodeError::LimitExceeded)?,
        )?;
    }
    let mut rows = Vec::new();
    for _ in 0..count {
        if d.config.limit().is_some() {
            d.bytes_read -= stride;
        }
        rows.push(row(d)?);
    }
    // A second formulation of last-original-row retention. Reverse the
    // original order within each stable group before retaining its first row.
    rows.reverse();
    rows.sort_by_key(|r| r.0);
    rows.dedup_by_key(|r| r.0);
    if rows.len() <= 64 {
        Ok(Votes::Ring(rows.into()))
    } else {
        Ok(Votes::Tree(rows.into_iter().collect()))
    }
}

#[inline(always)]
fn pair(d: &mut Decoder<'_>) -> Result<(u64, u64), DecodeError> {
    Ok((u64::decode(d)?, u64::decode(d)?))
}

pub fn decode(d: &mut Decoder<'_>) -> Result<Qc, DecodeError> {
    Ok(Qc {
        pair: pair(d)?,
        f30: u64::decode(d)?,
        f38: u64::decode(d)?,
        f40: u64::decode(d)?,
        hash: decode_u8_array(d)?,
        sigs: votes(d)?,
    })
}
