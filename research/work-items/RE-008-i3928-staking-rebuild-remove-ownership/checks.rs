// SPDX-License-Identifier: MIT
#[path="candidate.rs"] mod candidate;
use candidate::*;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::alloc::{GlobalAlloc, Layout, System};
static WATCH: [AtomicUsize;2] = [AtomicUsize::new(0),AtomicUsize::new(0)];
static FREES: [AtomicUsize;2] = [AtomicUsize::new(0),AtomicUsize::new(0)];
struct Audit;
unsafe impl GlobalAlloc for Audit {
 unsafe fn alloc(&self,l:Layout)->*mut u8 { unsafe { System.alloc(l) } }
 unsafe fn dealloc(&self,p:*mut u8,l:Layout) {
  for j in 0..2 {if WATCH[j].load(SeqCst)==p as usize {FREES[j].fetch_add(1,SeqCst);}}
  unsafe {System.dealloc(p,l)}
 }
}
#[global_allocator] static ALLOC: Audit=Audit;
fn row48(i:usize)->Row48 {Row48{a:i as u64,b:!(i as u64),c:i as u64*19,key:[i as u8;20],flag:i%2==0}}
fn row112(i:usize)->Row112 {Row112{f0:i%2==0,f1:i as u16,f2:[i as u8;4],f3:([i as u8;20],format!("primary-{i:04}")),f4:[i as u64;4],f5:if i%2==0 {Some(format!("optional-{i:04}"))} else {None}}}
fn id48(r:&Row48)->usize {assert_eq!(r.b,!r.a);assert_eq!(r.c,r.a*19);assert_eq!(r.key,[r.a as u8;20]);assert_eq!(r.flag,r.a%2==0);r.a as usize}
fn id112(r:&Row112)->usize {let i=r.f4[0] as usize;assert_eq!(r.f4,[i as u64;4]);assert_eq!(r.f0,i%2==0);assert_eq!(r.f1,i as u16);assert_eq!(r.f2,[i as u8;4]);assert_eq!(r.f3.0,[i as u8;20]);assert_eq!(r.f3.1,format!("primary-{i:04}"));assert_eq!(r.f5,if i%2==0{Some(format!("optional-{i:04}"))}else{None});i}
fn pointers(r:&Row112)->[usize;2] {[r.f3.1.as_ptr() as usize,r.f5.as_ref().map_or(0,|s|s.as_ptr() as usize)]}
fn ring<T>(c:usize,h:usize,n:usize,f:fn(usize)->T)->VecDeque<T> {
 let mut d=VecDeque::with_capacity(c);assert_eq!(d.capacity(),c);
 for i in 0..c {d.push_back(f(i));}
 for _ in 0..h {d.pop_front();}
 d.truncate(n);
 while d.len()<n {d.push_back(f(h+d.len()));}
 d
}
#[test]
fn exhaustive_removal_and_owned_payloads() {
 assert_eq!(std::mem::size_of::<Row48>(),48);assert_eq!(std::mem::size_of::<Row112>(),112);
 assert_eq!(std::mem::align_of::<Row48>(),8);assert_eq!(std::mem::align_of::<Row112>(),8);
 let mut cases=0;let mut wrapped=0;let mut audited=0;
 for c in (0..=16).chain([31,32,33,63,64,65]) {
  let lengths:Vec<usize>=if c<=16 {(0..=c).collect()}else{vec![0,1,2,c/2,c-1,c]};
  for h in 0..c.max(1) {for &n in &lengths {for index in (0..=n+1).chain([usize::MAX]) {
   let mut a=ring(c,h,n,row48);let mut b=ring(c,h,n,row112);
   let expected:Vec<_>=a.iter().map(id48).collect();assert_eq!(expected,b.iter().map(id112).collect::<Vec<_>>());
   let before:Vec<_>=b.iter().map(pointers).collect();
   if !a.as_slices().1.is_empty(){wrapped+=1;}
   let wanted=expected.get(index).copied();
   for j in 0..2 {WATCH[j].store(if index<n {before[index][j]}else{0},SeqCst);FREES[j].store(0,SeqCst);}
   let ar=remove_row48(&mut a,index);let br=remove_row112(&mut b,index);
   assert_eq!(ar.as_ref().map(id48),wanted);assert_eq!(br.as_ref().map(id112),wanted);
   for j in 0..2 {assert_eq!(FREES[j].load(SeqCst),0,"remove must transfer ownership");}
   let survivors:Vec<_>=expected.iter().enumerate().filter(|(j,_)|*j!=index).map(|(_,v)|*v).collect();
   assert_eq!(a.iter().map(id48).collect::<Vec<_>>(),survivors);
   assert_eq!(b.iter().map(id112).collect::<Vec<_>>(),survivors);
   let ps:Vec<_>=before.iter().enumerate().filter(|(j,_)|*j!=index).map(|(_,p)|*p).collect();
   assert_eq!(b.iter().map(pointers).collect::<Vec<_>>(),ps);
   if let Some(ref r)=br {assert_eq!(pointers(r),before[index]);}
   drop(br);
   for j in 0..2 {assert_eq!(FREES[j].load(SeqCst),usize::from(WATCH[j].load(SeqCst)!=0));}
   // Clear watched pointers before any allocator reuse; then tear down survivors.
   for j in 0..2 {if WATCH[j].swap(0,SeqCst)!=0 {audited+=1;}}
   drop(b);cases+=1;
  }}}
 }
 println!("cases={cases}; wrapped={wrapped}; removed string allocations freed once={audited}");
}
