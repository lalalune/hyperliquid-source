// SPDX-License-Identifier: MIT
#[path="dispatch.rs"] mod dispatch;
use dispatch::*;
struct Probe(Vec<&'static str>);
impl Helpers for Probe {
 fn object(&mut self,o:&mut Output,_:Value){self.0.push("object");*o=[23;23];}
 fn array(&mut self,o:&mut Output,_:&mut [u64]){self.0.push("array");*o=[29;23];}
 fn invalid_type(&mut self,_:&mut Value)->u64{self.0.push("invalid");0xfedc_ba98_7654_3210}
 fn release(&mut self,_:&mut Value){self.0.push("release");}
}
fn main(){
 for arg in std::env::args().skip(1){
  let tag=u64::from_str_radix(&arg,16).unwrap();let mut input=[0;9];input[0]=tag;
  let mut out=[99;23];let mut probe=Probe(vec![]);
  deserialize_container(&mut out,&mut input,&mut probe);
  println!("{tag:016x}\t{}\t{}\t{}\t{}",probe.0.join(","),out[0],out[1],out[22]);
 }
}
