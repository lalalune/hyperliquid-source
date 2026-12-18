// SPDX-License-Identifier: MIT
// Independent native-layout candidate. Collection internals are Rust std.
use std::{cmp::Reverse, collections::{BTreeMap, BinaryHeap, VecDeque}, num::NonZeroI32};
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Time(pub u32, pub u32);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Stamp(pub NonZeroI32, pub Time);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Entry(pub Stamp, pub [u8;20], pub u64);
#[derive(Clone, Debug)]
pub enum Map<K,V> { Ring(VecDeque<(K,V)>), Tree(BTreeMap<K,V>) }
impl<K:Ord,V> Map<K,V> {
    #[inline(always)]
    fn search(rows:&VecDeque<(K,V)>, key:&K)->Result<usize,usize> {
        rows.binary_search_by(|row| row.0.cmp(key))
    }
    #[inline(always)]
    fn get(&self, key:&K)->Option<&V> {
        match self { Self::Tree(t)=>t.get(key), Self::Ring(r)=>Self::search(r,key).ok().and_then(|i|r.get(i)).map(|r|&r.1) }
    }
    #[inline(always)]
    fn contains(&self,key:&K)->bool {
        match self {Self::Tree(t)=>t.contains_key(key), Self::Ring(r)=>Self::search(r,key).is_ok()}
    }
}
#[repr(C,align(8))]
#[derive(Clone, Debug)]
pub struct Order(pub [u8;104]);
pub struct Tracker {pub heap:BinaryHeap<Reverse<Entry>>, pub users:Map<[u8;20],Map<u64,Order>>}
// Representative drop-free output row. The collector's real payload is unresolved.
pub type ResultRow=[u8;160];
// Field sequence observed at rsp+0xa0; private closure type spelling is unknown.
#[repr(C)]
pub struct Dispatch<'a> {
 pub keys:std::vec::IntoIter<([u8;20],u64)>,
 pub tracker:&'a mut Tracker, pub now:&'a Stamp, pub flag:&'a bool,
 pub context_a:*mut (),pub context_b:*mut (),pub context_c:*mut (),
}
#[cfg(not(test))]
extern "Rust" {fn collector(d:Dispatch<'_>)->Vec<ResultRow>;}
#[cfg(test)]
use tests::collector;
#[no_mangle]
pub fn drain(tracker:&mut Tracker,now:&Stamp,flag:bool,a:*mut (),b:*mut (),c:*mut ())->Vec<ResultRow> {
 let mut keys=Vec::new();
 while let Some(Reverse(entry))=tracker.heap.peek().copied() {
  let Some(orders)=tracker.users.get(&entry.1) else {tracker.heap.pop();continue};
  if !orders.contains(&entry.2) {tracker.heap.pop();continue}
  if entry.0 > *now {break}
  tracker.heap.pop();
  keys.push((entry.1,entry.2));
 }
 unsafe {collector(Dispatch{keys:keys.into_iter(),tracker,now,flag:&flag,context_a:a,context_b:b,context_c:c})}
}
#[cfg(not(test))]
mod allocator {
 struct CompareOnly;
 extern "C" {fn malloc(n:usize)->*mut u8;fn sdallocx(p:*mut u8,n:usize,flags:i32);}
 unsafe impl std::alloc::GlobalAlloc for CompareOnly {
  unsafe fn alloc(&self,l:std::alloc::Layout)->*mut u8 {malloc(l.size())}
  unsafe fn dealloc(&self,p:*mut u8,l:std::alloc::Layout){sdallocx(p,l.size(),0)}
 }
 #[global_allocator]static A:CompareOnly=CompareOnly;
}
#[cfg(test)]
mod tests;
