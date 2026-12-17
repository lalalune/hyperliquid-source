// MIT. Independent schema and byte-sequence probe for node #115.
use serde::{Deserialize, de::{self, Visitor, Deserializer}};
use std::fmt;
#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename="EventType")]
pub enum EventType { Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal,
    FinalizedValidatorSetUpdate, RequestedValidatorSetUpdateEvent }
#[derive(Debug, Deserialize, PartialEq)]
pub struct EthEventId {
    #[serde(rename="b",alias="block_number")] pub block: u64,
    #[serde(rename="t",alias="tx_index")] pub transaction: u64,
    #[serde(rename="e",alias="event_type")] pub event: EventType,
    #[serde(rename="i",alias="event_index")] pub index: u64,
    #[serde(rename="h",alias="tx_hash")] pub hash: Hash32,
}
#[derive(Debug, PartialEq)]
pub struct Hash32([u8;32]);
#[allow(dead_code)]
enum Length<'a> { Exact(&'a mut [u8]), Between(usize, &'a mut [u8]) }
struct HashVisitor<'a>(Length<'a>);
impl fmt::Display for Length<'_> {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {
        match self { Self::Exact(b)=>write!(f,"length of {}",b.len()*2),
            Self::Between(n,b)=>write!(f,"length between ({}; {}]",n*2,b.len()*2) }
    }
}
impl<'de> Visitor<'de> for HashVisitor<'_> {
    type Value=usize;
    fn expecting(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {
        write!(f,"a (both 0x-prefixed or not) hex string or byte array containing {} bytes",self.0)
    }
    fn visit_bytes<E:de::Error>(self, v:&[u8])->Result<usize,E> {
        let out=match self.0 {Length::Exact(b)=>b,Length::Between(_,b)=>b};
        if v.len()!=out.len(){return Err(E::invalid_length(v.len(),&"32 bytes"));}
        out.copy_from_slice(v);Ok(v.len())
    }

}
impl<'de> Deserialize<'de> for Hash32 {
    fn deserialize<D:Deserializer<'de>>(d:D)->Result<Self,D::Error> {
        let mut b=[0;32];d.deserialize_str(HashVisitor(Length::Exact(&mut b)))?;Ok(Self(b))
    }
}
#[inline(never)]
pub fn decode(b:&[u8])->Result<EthEventId,rmp_serde::decode::Error> { rmp_serde::from_slice(b) }
fn main(){std::hint::black_box(decode(std::hint::black_box(&[]))).ok();}
#[cfg(test)] mod tests {
    use super::*;
    fn bin(b:&[u8], marker:u8)->Vec<u8>{let mut v=vec![marker];
        match marker {0xc4=>v.push(b.len() as u8),0xc5=>v.extend((b.len() as u16).to_be_bytes()),0xc6=>v.extend((b.len() as u32).to_be_bytes()),_=>unreachable!()};v.extend(b);v}
    #[test] fn short_sequences(){
        for marker in [0xc4,0xc5,0xc6] { for n in 0..3 { let b=[1,2];let e=decode(&bin(&b[..n],marker)).unwrap_err();
            assert_eq!(e.to_string(),format!("invalid length {n}, expected struct EthEventId with 5 elements")); }}
    }
    #[test] fn every_byte_is_rejected_at_event_before_later_fields(){
        for marker in [0xc4,0xc5,0xc6] { for e in 0..=255u8 { for tail in [&[][..],&[3][..],&[255,0][..],&[255,255,255][..]] {
            let mut b=vec![255,0,e];b.extend(tail);
            assert_eq!(decode(&bin(&b,marker)).unwrap_err().to_string(),format!("invalid type: integer `{e}`, expected enum EventType"));
        }}}
    }
    #[test] fn array_control_accepts_named_event_and_bytes_hash(){
        let mut b=b"\x95\x01\x02\xa7Deposit\x03\xc4\x20".to_vec();b.extend([0;32]);
        let got=decode(&b).unwrap();assert_eq!((got.block,got.transaction,got.event,got.index,got.hash.0),(1,2,EventType::Deposit,3,[0;32]));
    }
}
