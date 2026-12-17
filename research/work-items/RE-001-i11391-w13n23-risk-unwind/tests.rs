// SPDX-License-Identifier: MIT
#[path="probe.rs"] mod probe;
use probe::*;
use std::alloc::{GlobalAlloc,Layout,System};
use std::sync::atomic::{AtomicUsize,Ordering::SeqCst};
static WATCH:[AtomicUsize;3]=[const {AtomicUsize::new(0)};3];
static FREED:[AtomicUsize;3]=[const {AtomicUsize::new(0)};3];
static STAGE:AtomicUsize=AtomicUsize::new(0);
struct Tracking;
unsafe impl GlobalAlloc for Tracking {
 unsafe fn alloc(&self,l:Layout)->*mut u8 {System.alloc(l)}
 unsafe fn dealloc(&self,p:*mut u8,l:Layout) {
  for i in 0..3 { if WATCH[i].compare_exchange(p as usize,0,SeqCst,SeqCst).is_ok() {FREED[i].fetch_add(1,SeqCst);} }
  System.dealloc(p,l)
 }
}
#[global_allocator] static ALLOC:Tracking=Tracking;
#[no_mangle]
fn collect_rows(s:&mut IterState)->Vec<Row> {
 assert_eq!((s.tag,s.option_ptr,s.skip,s.tail),(1,0,1,[0,0]));
 assert_eq!(s.next,s.first);assert_eq!(s.next_end,s.end);
 if STAGE.load(SeqCst)==1 {panic!("collector injection")}
 let n=unsafe {s.end.offset_from(s.first)} as usize;
 let rows:Vec<_>=(0..n).map(|i| {
  let t=unsafe {&*s.first.add(i)};
  Row{words:[t.bound,0,0,t.deduction],leverage:t.leverage}
 }).collect();
 if n>0 {WATCH[2].store(rows.as_ptr() as usize,SeqCst);}
 rows
}
#[no_mangle]
fn build_map(rows:Vec<Row>)->[u64;4] {
 if STAGE.load(SeqCst)==2 {panic!("builder injection")}
 [rows.len() as u64, rows.first().map_or(0,|r|r.words[0]), rows.last().map_or(0,|r|r.words[3]),0x1234]
}
#[no_mangle]
fn calibration_step(data:&[u8])->usize {data.len()}
#[test]
fn transfer_and_cleanup_boundaries() {
 assert_eq!(std::mem::size_of::<Tier>(),24);
 assert_eq!(std::mem::size_of::<Snapshot>(),56);
 assert_eq!(std::mem::size_of::<Stored>(),64);
 assert_eq!(std::mem::size_of::<IterState>(),72);
 for n in [0,1,2,20,21,64,65,1024] {
  for stage in 0..3 {
   for i in 0..3 {WATCH[i].store(0,SeqCst);FREED[i].store(0,SeqCst);}
   STAGE.store(stage,SeqCst);
   let name="opaque-name-🦀".to_owned();
   let tiers:Vec<_>=(0..n).map(|i|Tier{bound:u64::MAX-i as u64,deduction:i as u64,leverage:255}).collect();
   WATCH[0].store(name.as_ptr() as usize,SeqCst);
   if n>0 {WATCH[1].store(tiers.as_ptr() as usize,SeqCst);}
   let original_name=name.as_ptr();
   let input=Snapshot{name,tiers,metadata:u64::MAX};
   let result=std::panic::catch_unwind(||convert(input));
   if stage==0 {
    let out=match result {Ok(v)=>v,Err(_)=>panic!("unexpected panic")};
    assert_eq!(out.name.as_ptr(),original_name);
    assert_eq!(out.name,"opaque-name-🦀"); assert_eq!(out.metadata,u64::MAX);
    assert_eq!(out.map,[n as u64,if n>0 {u64::MAX}else{0},if n>0 {n as u64-1}else{0},0x1234]);
    assert_eq!(FREED[0].load(SeqCst),0); drop(out);
   } else {assert!(result.is_err());}
   assert_eq!(FREED[0].load(SeqCst),1);
   assert_eq!(FREED[1].load(SeqCst),usize::from(n>0));
   assert_eq!(FREED[2].load(SeqCst),usize::from(n>0 && stage!=1));
  }
 }
 STAGE.store(0,SeqCst);
 assert_eq!(calibration(vec![1,2,3]),3);
}
