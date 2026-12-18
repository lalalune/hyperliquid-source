// SPDX-License-Identifier: MIT
#[path="candidate.rs"] mod candidate;
use candidate::*;
use std::{cell::RefCell,io::{self,BufRead},panic::{catch_unwind,AssertUnwindSafe}};
struct State { mode:u64, first:Box<[u8;64]>, second:Box<[u8;64]>, events:Vec<String> }
thread_local! { static STATE:RefCell<State> = RefCell::new(State {mode:0,first:Box::new([0;64]),second:Box::new([0;64]),events:vec![]}); }
#[unsafe(no_mangle)]
fn allocate(size:usize)->*mut u8 { STATE.with(|s| { let mut s=s.borrow_mut();s.events.push(format!("alloc:{size}"));if s.mode==4 {std::ptr::null_mut()}else{s.first.as_mut_ptr()} }) }
#[unsafe(no_mangle)]
fn allocation_failure(align:usize,size:usize)->! { STATE.with(|s|s.borrow_mut().events.push(format!("oom:{align}:{size}")));panic!("synthetic allocation boundary") }
#[unsafe(no_mangle)]
extern "C" fn release(ptr:*mut u8,size:usize,align:usize) { STATE.with(|s| {let mut s=s.borrow_mut();let id=if ptr==s.first.as_mut_ptr(){1}else if ptr==s.second.as_mut_ptr(){2}else{0};s.events.push(format!("free:{id}:{size}:{align}"));}) }
#[unsafe(no_mangle)]
fn writer_boundary(value: &&[u8;2],e:&mut Encoder)->Result<(),Error> {
 let mode=STATE.with(|s|{ let mut s=s.borrow_mut();s.events.push(format!("write:{}:{}:{}:{}:{}:{}",value[0],value[1],e.config.a,e.config.b,e.buffer.capacity,e.buffer.length));s.mode });
 if mode==0 { unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(),e.buffer.pointer,2);*e.buffer.pointer.add(2)=0; } e.buffer.length=3;return Ok(()) }
 if mode==2 { panic!("synthetic writer unwind") }
 if mode==3 { e.buffer.pointer=STATE.with(|s|s.borrow_mut().second.as_mut_ptr());e.buffer.capacity=11; }
 if mode==5 { e.buffer.capacity=0; }
 let v=[0x1122334455667788,0x8877665544332211,0xfedcba9876543210];
 Err(match value[0]%8 {0=>Error::E0(v),1=>Error::E1(v),2=>Error::E2(v),3=>Error::E3(v),4=>Error::E4(v),5=>Error::E5(v),6=>Error::E6(v),_=>Error::E7(v)})
}
fn main(){
 std::panic::set_hook(Box::new(|_|{}));
 for line in io::stdin().lock().lines(){ let line=line.unwrap();let v:Vec<u64>=line.split_whitespace().map(|s|s.parse().unwrap()).collect();
 STATE.with(|s|{let mut s=s.borrow_mut();s.mode=v[0];s.events.clear();});
 let answer=catch_unwind(AssertUnwindSafe(||greeting_owned(&[v[1] as u8,v[2] as u8],Config{a:v[3],b:v[4]})));
 let result=match answer {
 Ok(Ok(b))=>{let bytes=unsafe {std::slice::from_raw_parts(b.pointer,b.length)};let out=format!("ok:{}:{}:{}",b.capacity,b.length,bytes.iter().map(|x|format!("{x:02x}")).collect::<String>());std::mem::forget(b);out},
 Ok(Err(e))=>{let (tag,p)=match e {Error::E0(p)=>(0,p),Error::E1(p)=>(1,p),Error::E2(p)=>(2,p),Error::E3(p)=>(3,p),Error::E4(p)=>(4,p),Error::E5(p)=>(5,p),Error::E6(p)=>(6,p),Error::E7(p)=>(7,p)};format!("err:{tag}:{:x}:{:x}:{:x}",p[0],p[1],p[2])},
 Err(_)=>"panic".into()};
 STATE.with(|s| println!("{}|{}",result,s.borrow().events.join(",")));
 }
}
