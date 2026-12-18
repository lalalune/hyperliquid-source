// MIT. Executes the same generic candidate and real overflow-checked SizeWriter.
#[path="probe.rs"] mod candidate;
use candidate::{Deque96,Row};
use size_model::*;
use std::collections::VecDeque;
use std::panic::{catch_unwind,AssertUnwindSafe};
fn row(i:u64)->([u8;20],Row) { ([i as u8;20],Row { first:Limbs([i,250,251,65535]),second:Limbs([65536,u32::MAX as u64,1u64<<32,u64::MAX]),tail:0xfe }) }
fn scalar(v:u64)->Vec<u8> {
    let n=if v<=250 { return vec![v as u8] } else if v<=65535 {2} else if v<=0xffff_ffff {4} else {8};
    let mut b=vec![match n {2=>251,4=>252,_=>253}];
    for k in 0..n { b.push((v>>(k*8)) as u8); } b
}
#[derive(Default)] struct Sink {bytes:Vec<u8>, calls:usize,fail:Option<usize>}
impl Writer for Sink {
 fn write(&mut self,b:&[u8])->Res {
   let call=self.calls;self.calls+=1;
   if self.fail==Some(call) {return Err(EncodeError::Io {inner:0x51,index:call});}
   self.bytes.extend_from_slice(b);Ok(())
 }
}
struct Out(Sink);
impl Encoder for Out {type W=Sink;fn writer(&mut self)->&mut Sink {&mut self.0}}
fn expected(q:&Deque96)->Vec<u8> {
 let mut b=scalar(q.0.len() as u64);
 for (a,r) in &q.0 { b.extend_from_slice(a);for v in r.first.0.into_iter().chain(r.second.0) {b.extend(scalar(v));}b.push(r.tail); } b
}
fn increments(q:&Deque96)->Vec<usize> {
 let mut out=vec![];
 let mut integer=|v| {let n=scalar(v).len();out.push(1);if n>1 {out.push(n-1);}};
 integer(q.0.len() as u64);
 for (_,r) in &q.0 {
  out.push(20);
  for v in r.first.0.into_iter().chain(r.second.0) {let n=scalar(v).len();out.push(1);if n>1 {out.push(n-1);}}
  out.push(1);
 } out
}
#[test] fn wrapped_order_and_real_bytes() {
 let mut cases=0;
 for cap in 1..=20 {for len in 0..=cap {for rot in 0..2*cap {
   let mut q=VecDeque::with_capacity(cap);
   for i in 0..cap {q.push_back(row(i as u64));}
   for i in 0..rot {q.pop_front();q.push_back(row((cap+i) as u64));}
   q.truncate(len);let q=Deque96(q);
   assert_eq!(q.0.iter().map(|r|r.1.first.0[0]).collect::<Vec<_>>(),(rot..rot+len).map(|x|x as u64).collect::<Vec<_>>());
   let want=expected(&q);let mut out=Out(Sink {bytes:vec![0xa5,0x5a],..Sink::default()});q.encode(&mut out).unwrap();
   assert_eq!(&out.0.bytes[..2],&[0xa5,0x5a]);assert_eq!(&out.0.bytes[2..],want);
   let mut size=Sizer {config:[0;2],writer:SizeWriter {bytes_written:2}};q.encode(&mut size).unwrap();assert_eq!(size.writer.bytes_written,want.len()+2);cases+=1;
 }}}
 println!("wrapped wire/size cases={cases}");
}
#[test] fn all_write_failures_preserve_prefix() {
 let q=Deque96(VecDeque::from([row(1),row(1<<32)]));
 let steps=increments(&q);let want=expected(&q);let mut used=0;
 for (at,n) in steps.iter().enumerate() {
  let mut out=Out(Sink {bytes:vec![9,8],fail:Some(at),..Sink::default()});
  match q.encode(&mut out) {Err(EncodeError::Io {inner:0x51,index})=>assert_eq!(index,at),r=>panic!("unexpected {r:?}")};
  assert_eq!(out.0.calls,at+1);assert_eq!(&out.0.bytes[..2],&[9,8]);assert_eq!(&out.0.bytes[2..],&want[..used]);used+=n;
 }
 assert_eq!(used,want.len());println!("injected first-error boundaries={}",steps.len());
}
#[test] fn actual_overflow_retains_committed_stages() {
 std::panic::set_hook(Box::new(|_|{}));
 let q=Deque96(VecDeque::from([row(251),row(u64::MAX)]));let steps=increments(&q);let total:usize=steps.iter().sum();
 for room in 0..=total+1 {
  let start=usize::MAX-room;let mut expected=start;let mut ok=true;
  for n in &steps {match expected.checked_add(*n) {Some(v)=>expected=v,None=>{ok=false;break;}}}
  let mut s=Sizer {config:[0;2],writer:SizeWriter {bytes_written:start}};
  let r=catch_unwind(AssertUnwindSafe(||q.encode(&mut s)));
  assert_eq!(r.is_ok(),ok);if let Ok(r)=r {r.unwrap();}assert_eq!(s.writer.bytes_written,expected);
 }
 println!("actual checked-overflow state cases={}",total+2);
}
#[test] fn length_and_scalar_boundaries() {
 for n in [0,1,250,251,252,65535,65536] {
   let q=Deque96(std::iter::repeat_with(||row(0)).take(n).collect());let mut out=Out(Sink::default());q.encode(&mut out).unwrap();
   let prefix=scalar(n as u64);assert_eq!(&out.0.bytes[..prefix.len()],prefix);assert_eq!(out.0.bytes,expected(&q));
 }
 for (v,want) in [(0,vec![0]),(250,vec![250]),(251,vec![251,251,0]),(65535,vec![251,255,255]),(65536,vec![252,0,0,1,0]),(u32::MAX as u64,vec![252,255,255,255,255]),(1u64<<32,vec![253,0,0,0,0,1,0,0,0]),(u64::MAX,vec![253,255,255,255,255,255,255,255,255])] {
  let mut out=Sink::default();varint_u64_ordered(&mut out,Endian::Little,v).unwrap();assert_eq!(out.bytes,want);
  let mut out=Sink::default();varint_u64_ordered(&mut out,Endian::Big,v).unwrap();let mut big=want.clone();if big.len()>1 {big[1..].reverse();}assert_eq!(out.bytes,big);
 }
 assert_eq!(std::mem::size_of::<([u8;20],Row)>(),96);
 assert_eq!(std::mem::offset_of!(([u8;20],Row),1),24);
 assert_eq!(std::mem::offset_of!(Row,second),32);
 assert_eq!(std::mem::offset_of!(Row,tail),64);
 assert_eq!(std::mem::size_of::<Res>(),32);
}
