#[path="probe.rs"] mod probe;
use size_model::*;
use probe::{word::Word, ip::Ip, rows::Info};
use std::collections::BTreeMap;
const VALUES: &[(u64,&[u8])] = &[
 (0,&[0]),(1,&[1]),(250,&[250]),(251,&[251,251,0]),
 (252,&[251,252,0]),(65535,&[251,255,255]),(65536,&[252,0,0,1,0]),
 (4294967295,&[252,255,255,255,255]),
 (4294967296,&[253,0,0,0,0,1,0,0,0]),
 (u64::MAX,&[253,255,255,255,255,255,255,255,255])];
struct Refusal { calls: usize, fail: usize, bytes: Vec<u8> }
impl Writer for Refusal {
 fn write(&mut self,b:&[u8])->Res { self.calls+=1; if self.calls==self.fail {return Err(EncodeError::UnexpectedEnd)} self.bytes.extend_from_slice(b); Ok(()) }
}
struct TestEnc(Refusal);
impl Encoder for TestEnc {type W=Refusal; fn writer(&mut self)->&mut Refusal {&mut self.0}}
fn main() {
 let mut cases=0;
 for &(v,wire) in VALUES {
  for cap in 0..12 {
   let mut b=Buffer{config:[0;2],writer:VecWriter{inner:Vec::with_capacity(cap)}};
   b.writer.inner.extend_from_slice(&[0xa7,0x55]);
   assert!(varint_usize(&mut b.writer,v as usize).is_ok());
   assert_eq!(&b.writer.inner[2..],wire); assert_eq!(&b.writer.inner[..2], &[0xa7,0x55]);
   if v<=u32::MAX as u64 {
    b.writer.inner.truncate(2); assert!(Word(v as u32).encode(&mut b).is_ok());
    assert_eq!(&b.writer.inner[2..],wire);
   }
   cases+=1;
  }
  for fail in 1..=3 {
   let calls=if wire.len()==1 {1} else {2};
   let mut e=TestEnc(Refusal{calls:0,fail,bytes:vec![]});
   let r=varint_usize(e.writer(),v as usize);
   assert_eq!(r.is_err(),fail<=calls);
   let expected=if fail==1 {&[][..]} else if fail==2 && calls==2 {&wire[..1]} else {wire};
   assert_eq!(e.0.bytes,expected); assert_eq!(e.0.calls,fail.min(calls));
   if v<=u32::MAX as u64 {
    let mut e=TestEnc(Refusal{calls:0,fail,bytes:vec![]});
    assert_eq!(Word(v as u32).encode(&mut e).is_err(),fail<=calls);
    assert_eq!(e.0.bytes,expected);assert_eq!(e.0.calls,fail.min(calls));
   }
   cases+=1;
  }
 }
 for &(n,prefix) in &[(0,&[0][..]),(1,&[1][..]),(2,&[2][..]),(250,&[250][..]),(251,&[251,251,0][..]),(252,&[251,252,0][..]),(65535,&[251,255,255][..]),(65536,&[252,0,0,1,0][..])] {
  let mut map=BTreeMap::new();
  for i in (0..n).rev() {map.insert(Ip((i as u32).to_be_bytes()),Info{count:VALUES[i%VALUES.len()].0,flag:i%2!=0});}
  let mut expected=prefix.to_vec();
  for i in 0..n {expected.push(0);expected.extend_from_slice(&(i as u32).to_be_bytes());expected.push((i%2) as u8);expected.extend_from_slice(VALUES[i%VALUES.len()].1);}
  for cap in [0,1,3,4,7,8,expected.len()+2] {
   let mut b=Buffer{config:[0;2],writer:VecWriter{inner:Vec::with_capacity(cap)}};
   b.writer.inner.extend_from_slice(&[0xa7,0x55]);
   assert!(probe::entry::vec_map(&map,&mut b).is_ok());
   assert_eq!(&b.writer.inner[..2],&[0xa7,0x55]);assert_eq!(&b.writer.inner[2..],expected);
   let mut size=Sizer{config:[0;2],writer:SizeWriter{bytes_written:2}};
   assert!(probe::entry::size_map(&map,&mut size).is_ok());assert_eq!(size.writer.bytes_written,b.writer.inner.len());
   cases+=1;
  }
 }
 println!("PASS {cases} scalar, refusal, and complete-map fixtures (including 65536 entries)");
}
