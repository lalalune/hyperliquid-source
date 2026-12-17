// SPDX-License-Identifier: MIT
#[path="probe.rs"] mod probe;
use std::fmt::{self,Write};
struct Decimal(u128);
impl fmt::Display for Decimal {
 fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {probe::recovered(&&self.0,f)}
}
struct Sink { left:usize, text:String }
impl Write for Sink {
 fn write_str(&mut self,s:&str)->fmt::Result {
  if s.len()>self.left {return Err(fmt::Error)}
  self.left-=s.len();self.text.push_str(s);Ok(())
 }
}
fn main(){
 let mut values=vec![0,1,9,10,u64::MAX as u128,(u64::MAX as u128)+1,u128::MAX];
 let mut power=1u128;
 for _ in 0..39 {values.extend([power-1,power,power+1]); if let Some(p)=power.checked_mul(10){power=p;} }
 values.sort();values.dedup();let mut checks=0;
 for n in &values {
  let d=Decimal(*n);
  let mut buf=[std::mem::MaybeUninit::<u8>::uninit();39];
  let start=probe::decimal_service(*n,&mut buf);
  assert!(start<39);
  let digits=unsafe{std::slice::from_raw_parts(buf.as_ptr().add(start).cast::<u8>(),39-start)};
  assert_eq!(digits,n.to_string().as_bytes());checks+=1;
  macro_rules! check {($fmt:literal)=>{assert_eq!(format!($fmt,d),format!($fmt,n));checks+=1;}}
  check!("{}");check!("{:+}");check!("{:040}");check!("{:+040}");check!("{:>45}");check!("{:<45}");check!("{:^45}");check!("{:🦀^45}");check!("{:#}");check!("{:.0}");check!("{:.50}");
  for capacity in [0,1,38,39,40,44,45,46] {
   let mut a=Sink{left:capacity,text:String::new()};let mut b=Sink{left:capacity,text:String::new()};
   let ra=write!(&mut a,"{:+045}",d);let rb=write!(&mut b,"{:+045}",n);
   assert_eq!(ra,rb);assert_eq!(a.text,b.text);assert_eq!(a.left,b.left);checks+=1;
  }
 }
 println!("values={} boundary/format/error checks={}",values.len(),checks);
}
