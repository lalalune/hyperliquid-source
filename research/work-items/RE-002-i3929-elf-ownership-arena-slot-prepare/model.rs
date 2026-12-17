// Independently authored MIT model. Abstract helper responses; no target execution.
use std::{collections::BTreeMap, io::{self, BufRead}};
type Mem = BTreeMap<u64, u8>;
fn get(m: &Mem, a:u64, n:u64)->u64 { (0..n).map(|i| (*m.get(&(a+i)).expect("unmapped read") as u64) << (8*i)).sum() }
fn put(m: &mut Mem, a:u64, n:u64, x:u64) { for i in 0..n { assert!(m.contains_key(&(a+i))); m.insert(a+i,(x>>(8*i)) as u8); } }
fn slot(i:u32)->u64 { match i {4096=>0,4097=>1,_=>i.wrapping_add(2) as u64} }
fn main() {
 for line in io::stdin().lock().lines() {
  let line=line.unwrap();let v:Vec<u64>=line.split_whitespace().map(|s|s.parse().unwrap()).collect();
  let fail_alloc=v[0]!=0;let fail_construct=v[1]!=0;let mut m=Mem::new();
  for p in v[2..].chunks_exact(2) { m.insert(p[0],p[1] as u8); }
  let state=get(&m,0x6712130,8);let head=get(&m,state+16,8);let mut calls=Vec::new();
  let selected=if head==0 || get(&m,head+16,8)==0 {get(&m,state+8,4) as u32} else {
   let node=get(&m,head+16,8);let prev=get(&m,node+8,8);let next=get(&m,node+16,8);
   if node==head {put(&mut m,state+16,8,if prev==node {0} else {prev});}
   if prev!=node || next!=node {
    put(&mut m,prev+16,8,next);put(&mut m,next+8,8,prev);
    put(&mut m,node+8,8,node);put(&mut m,node+16,8,node);
   }
   get(&m,node,4) as u32
  };
  let cell=state+24+8*slot(selected);let mut result=u32::MAX;
  let ready=if get(&m,cell,8)!=0 {true} else {
   calls.push(0x636b0a0u64);calls.push(0x636b370);
   if fail_alloc {false} else {
    let p=0x300000000u64;put(&mut m,p,4,selected as u64);put(&mut m,p+80,8,p+88);put(&mut m,cell,8,p);true
   }
  };
  if ready {
   calls.push(0x634ebb0);
   if !fail_construct {
    if get(&m,state+8,4)==selected as u64 {put(&mut m,state+8,4,selected.wrapping_add(1) as u64);}
    result=selected;
   }
  }
  print!("{} {}",result,calls.len());for c in calls {print!(" {}",c);}
  for (a,b) in m {print!(" {} {}",a,b);}println!();
 }
}
