extern crate bridge_tail_dispatch as recovered;
use recovered::{Node,entry as append_sequence};
use std::{cell::RefCell,io::{self,BufRead}};
thread_local! {static TRACE: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };}
fn trace(s:String) {TRACE.with(|t|t.borrow_mut().push(s));}
fn id(n:&Node<'_>)->u8 {match n {Node::Static(_,p)|Node::Dynamic(_,p)=>p[0],Node::StaticGroup(_)=>101,Node::DynamicGroup(_)=>103,Node::Array(_)=>104}}
fn h(n:&Node<'_>)->u32 {match n {Node::Static(c,_)=>c.checked_mul(32).unwrap(),Node::StaticGroup(v)=>v.iter().try_fold(0u32,|a,n|a.checked_add(h(n))).unwrap(),_=>32}}
fn t(n:&Node<'_>)->u32 {match n {Node::Static(..)|Node::StaticGroup(..)=>0,Node::Dynamic(c,_)=>c.checked_mul(32).unwrap(),Node::DynamicGroup(v)|Node::Array(v)=>v.iter().try_fold(if matches!(n,Node::Array(_)){32u32}else{0},|a,n|a.checked_add(h(n)).and_then(|a|a.checked_add(t(n)))).unwrap()}}
#[no_mangle] fn external_head_size(n:&Node<'_>)->u32 {trace(format!("h{}",id(n)));h(n)}
#[no_mangle] fn external_tail_size(n:&Node<'_>)->u32 {trace(format!("t{}",id(n)));t(n)}
#[no_mangle] fn external_write_head(n:&Node<'_>,out:&mut Vec<[u8;32]>,offset:u32) {trace(format!("w{}:{offset}",id(n))); let mut w=[0;32];w[0]=id(n);w[28..].copy_from_slice(&offset.to_be_bytes());out.push(w);}
#[no_mangle] fn external_write_raw(out:&mut Vec<[u8;32]>,p:&[u8;40]) {trace(format!("r{}",p[0]));out.push([p[0];32]);}
fn parse(it:&mut std::str::SplitWhitespace<'_>)->Node<'static> {let tag:u8=it.next().unwrap().parse().unwrap();let x:u32=it.next().unwrap().parse().unwrap();match tag {0|2=>{let id:u8=it.next().unwrap().parse().unwrap();let mut p=[0;40];p[0]=id;let p=Box::leak(Box::new(p));if tag==0 {Node::Static(x,p)}else{Node::Dynamic(x,p)}},1|3|4=>{let v=(0..x).map(|_|parse(it)).collect();match tag{1=>Node::StaticGroup(v),3=>Node::DynamicGroup(v),_=>Node::Array(v)}},_=>panic!()}}
fn layout() {
 assert_eq!(std::mem::size_of::<Node>(),32);assert_eq!(std::mem::align_of::<Node>(),8);
 let v=Vec::<[u8;32]>::with_capacity(5); unsafe { let b=&v as *const Vec<[u8;32]> as *const usize; assert_eq!(*b,5); assert_eq!(*b.add(1),v.as_ptr() as usize); assert_eq!(*b.add(2),0); }
 let p=[0;40];let n=Node::Static(0x12345678,&p);
 unsafe {let b=&n as *const Node as *const u8;assert_eq!(*(b as *const u32),0);assert_eq!(*(b.add(4) as *const u32),0x12345678);assert_eq!(*(b.add(8) as *const usize),p.as_ptr() as usize);}
 for tag in [1,3,4] {let v=vec![Node::Static(1,&p)];let ptr=v.as_ptr() as usize;let n=match tag{1=>Node::StaticGroup(v),3=>Node::DynamicGroup(v),_=>Node::Array(v)};unsafe {let b=&n as *const Node as *const u8;assert_eq!(*(b as *const u32),tag);assert_eq!(*(b.add(8) as *const usize),1);assert_eq!(*(b.add(16) as *const usize),ptr);assert_eq!(*(b.add(24) as *const usize),1);}}
}
fn main(){layout();std::panic::set_hook(Box::new(|_|{}));for line in io::stdin().lock().lines(){let l=line.unwrap();let mut it=l.split_whitespace();let capacity:usize=it.next().unwrap().parse().unwrap();let count:usize=it.next().unwrap().parse().unwrap();let nodes=(0..count).map(|_|parse(&mut it)).collect::<Vec<_>>();assert!(it.next().is_none());TRACE.with(|t|t.borrow_mut().clear());let mut out=Vec::with_capacity(capacity);out.push([0xa5;32]);let ok=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||append_sequence(&mut out,&nodes))).is_ok();let events=TRACE.with(|t|t.borrow().join(","));let bytes=out.iter().flatten().map(|b|format!("{b:02x}")).collect::<String>();println!("{}|{}|{}",if ok{"ok"}else{"panic"},events,bytes);}}

#[no_mangle] fn external_grow(o:&mut Vec<[u8;32]>) { assert_eq!(o.len(),o.capacity()); o.reserve(1); }
