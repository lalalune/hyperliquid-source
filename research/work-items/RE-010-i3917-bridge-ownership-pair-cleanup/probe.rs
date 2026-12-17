// MIT. Independent layout model of the bridge event/state pair cleanup.
#![allow(dead_code, private_interfaces)]
use std::collections::{BTreeMap, VecDeque};
use std::alloc::{GlobalAlloc, Layout};
struct Allocator;
unsafe extern "C" { fn malloc(n: usize) -> *mut u8; fn sdallocx(p:*mut u8, n:usize, flags:i32); }
unsafe impl GlobalAlloc for Allocator {
 unsafe fn alloc(&self,l:Layout)->*mut u8 { malloc(l.size()) }
 unsafe fn dealloc(&self,p:*mut u8,l:Layout) { sdallocx(p,l.size(),0) }
}
#[cfg(not(test))] #[global_allocator] static ALLOC:Allocator=Allocator;
enum Map<K,V> { Small(VecDeque<(K,V)>), Large(BTreeMap<K,V>) }
#[derive(PartialEq,Eq,PartialOrd,Ord)] struct UserUsd { user:[u8;20], usd:u64 }
struct Votes { validators:Map<[u8;32],()>, cold:Map<[u8;20],()> }
enum Quorum { Q(UserUsd), N }
struct State { quorum:Quorum, votes:Map<UserUsd,Votes> }
enum Event { Deposit, InvalidatedWithdrawal, RequestedWithdrawal, FinalizedWithdrawal, RequestedValidatorSetUpdate, FinalizedValidatorSetUpdate }
struct EventId { block:u64, tx:u64, event:Event, index:u64, hash:[u8;32] }
#[no_mangle] pub unsafe fn pair_cleanup(p:*mut (EventId,State)) { std::ptr::drop_in_place(p); }
#[no_mangle] pub unsafe fn ring_cleanup(p:*mut VecDeque<(UserUsd,Votes)>) { std::ptr::drop_in_place(p); }
#[no_mangle] pub unsafe fn tree_iter_cleanup(p:*mut std::collections::btree_map::IntoIter<UserUsd,Votes>) { std::ptr::drop_in_place(p); }
#[cfg(test)] mod tests {
 use super::*;
 use std::sync::atomic::{AtomicUsize,Ordering::SeqCst};
 static WATCH:AtomicUsize=AtomicUsize::new(0);
 static FREED:AtomicUsize=AtomicUsize::new(0);
 static BYTES:AtomicUsize=AtomicUsize::new(0);
 struct TestAllocator;
 unsafe impl GlobalAlloc for TestAllocator {
  unsafe fn alloc(&self,l:Layout)->*mut u8 { std::alloc::System.alloc(l) }
  unsafe fn dealloc(&self,p:*mut u8,l:Layout) {
   if p as usize == WATCH.load(SeqCst) { FREED.fetch_add(1,SeqCst); BYTES.store(l.size(),SeqCst); }
   std::alloc::System.dealloc(p,l)
  }
 }
 #[global_allocator] static TEST_ALLOC:TestAllocator=TestAllocator;
 fn votes()->Votes { Votes { validators:Map::Small(VecDeque::new()),cold:Map::Large(BTreeMap::new()) } }
 fn row(n:u64)->(UserUsd,Votes) { (UserUsd{user:[n as u8;20],usd:n}, votes()) }
 fn pair(m:Map<UserUsd,Votes>)->(EventId,State) {
  (EventId{block:0,tx:0,event:Event::Deposit,index:0,hash:[0;32]},State{quorum:Quorum::N,votes:m})
 }
 fn words(p:&(EventId,State))->[usize;4] {
  // Only ring instances: all four VecDeque words are initialized.
  unsafe { std::ptr::read_unaligned((p as *const _ as *const u8).add(0x68).cast()) }
 }
 #[test] fn ring_layout_and_exact_free() {
  assert_eq!(std::mem::size_of::<(EventId,State)>(),0x88);
  assert_eq!(std::mem::size_of::<(UserUsd,Votes)>(),96);
  for n in [0,1,2,63,64,65,129] {
   for rotate in [false,true] {
    let mut q=VecDeque::with_capacity(n+3);
    for k in 0..n { q.push_back(row(k as u64)); }
    if rotate && n>0 { for _ in 0..(n+2) { let x=q.pop_front().unwrap(); q.push_back(x); } }
    let cap=q.capacity(); let mut p=std::mem::ManuallyDrop::new(pair(Map::Small(q)));
    let w=words(&p);assert_eq!(w[0],cap);assert_eq!(w[3],n);
    assert_eq!(unsafe { std::ptr::addr_of!(p.1.votes).byte_offset_from(&*p as *const _ as *const Map<UserUsd,Votes>) },0x68);
    WATCH.store(w[1],SeqCst);FREED.store(0,SeqCst);BYTES.store(0,SeqCst);
    unsafe { pair_cleanup(&mut *p) };WATCH.store(0,SeqCst);
    assert_eq!(FREED.load(SeqCst),1);assert_eq!(BYTES.load(SeqCst),cap*96);
   }
  }
  let mut empty=std::mem::ManuallyDrop::new(pair(Map::Small(VecDeque::new())));
  assert_eq!(words(&empty)[0],0);unsafe{pair_cleanup(&mut *empty)};
 }
 #[test] fn tree_empty_and_populated() {
  for n in [0,1,2,11,12,64,65,129] {
   let mut t=BTreeMap::new();for k in 0..n { let (k,v)=row(k);t.insert(k,v); }
   let mut p=std::mem::ManuallyDrop::new(pair(Map::Large(t)));
   let base=&*p as *const _ as *const u8;
   assert_eq!(unsafe { base.add(0x68).cast::<u64>().read() },1u64<<63);
   // Read only initialized root discriminant; empty height is intentionally not read.
   let root=unsafe { base.add(0x70).cast::<usize>().read() };
   assert_eq!(root==0,n==0);
   if n>0 { WATCH.store(root,SeqCst);FREED.store(0,SeqCst); }
   unsafe{pair_cleanup(&mut *p)};WATCH.store(0,SeqCst);
   if n>0 { assert_eq!(FREED.load(SeqCst),1); }
  }
 }
}
