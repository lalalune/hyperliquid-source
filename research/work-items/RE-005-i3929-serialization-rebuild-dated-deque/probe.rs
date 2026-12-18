// MIT. Executes authored code only; fixture bytes arrive from the Python oracle.
use bincode::enc::{Encode,EncoderImpl,write::Writer};
use bincode::error::EncodeError;
use seq_encode::wire::Dt;
use std::{collections::VecDeque,io::{self,BufRead}};
fn hex(s:&str)->Vec<u8>{ if s=="-" {return vec![];} (0..s.len()).step_by(2).map(|i|u8::from_str_radix(&s[i..i+2],16).unwrap()).collect() }
#[derive(Default)]
struct Sink { bytes:Vec<u8>, chunks:Vec<Vec<u8>>, fail:Option<usize>, calls:usize }
impl Writer for Sink {
 fn write(&mut self, bytes:&[u8])->Result<(),EncodeError>{
  let at=self.calls; self.calls+=1;
  if self.fail==Some(at) {return Err(EncodeError::Other("injected"));}
  self.bytes.extend_from_slice(bytes); self.chunks.push(bytes.to_vec()); Ok(())
 }
}
fn main(){
 let mut fixtures=0; let mut failures=0; let mut wrapped=0;
 for line in io::stdin().lock().lines(){
  let line=line.unwrap(); let p:Vec<_>=line.split_whitespace().collect();
  let d=Dt{d:p[0].parse().unwrap(),s:p[1].parse().unwrap(),f:p[2].parse().unwrap()};
  let time=hex(p[3]); let count:usize=p[4].parse().unwrap(); let rotate:usize=p[5].parse().unwrap(); let prefix=hex(p[6]);
  let mut q=VecDeque::with_capacity(count+rotate);
  for _ in 0..rotate {q.push_back(([255;20],d));}
  for j in 0..count {q.push_back(([j as u8;20],d));}
  for _ in 0..rotate {q.pop_front();}
  // Preserve logical order while moving storage across the allocation boundary.
  for _ in 0..rotate {if let Some(x)=q.pop_front(){q.push_back(x);}}
  if !q.as_slices().1.is_empty(){wrapped+=1;}
  let mut expected=vec![0xa5,0x5a]; expected.extend(prefix);
  for (key,_) in &q {expected.extend(key); expected.extend(&time);}
  let mut sink=Sink::default(); sink.bytes=vec![0xa5,0x5a];
  let mut enc=EncoderImpl::new(sink,bincode::config::standard());
  q.encode(&mut enc).unwrap(); let good=enc.into_writer(); assert_eq!(good.bytes,expected,"wire fixture {fixtures}");
  let v=bincode::encode_to_vec(&q,bincode::config::standard()).unwrap(); assert_eq!(v,&expected[2..]);
  if count<=7 {
   for fail in 0..=good.chunks.len(){
    let mut sink=Sink::default();sink.fail=Some(fail);sink.bytes=vec![0xa5,0x5a];
    let mut enc=EncoderImpl::new(sink,bincode::config::standard());
    let result=q.encode(&mut enc);let sink=enc.into_writer();
    assert_eq!(result.is_err(),fail<good.chunks.len());
    assert_eq!(sink.calls,if fail<good.chunks.len(){fail+1}else{good.chunks.len()});
    let mut retained=vec![0xa5,0x5a];for c in good.chunks.iter().take(fail){retained.extend(c);}
    assert_eq!(sink.bytes,retained); failures+=1;
   }
  }
  fixtures+=1;
 }
 assert!(wrapped>0);println!("fixtures={fixtures} injected_failures={failures} wrapped={wrapped}");
}
