// SPDX-License-Identifier: MIT
// Independent representative of the consuming tree-to-vector helper.
use std::collections::btree_map::IntoIter;
#[derive(Eq,PartialEq,Ord,PartialOrd)]
#[repr(C)]
pub struct Key { pub id:u64, pub priority:u32 }
#[no_mangle]
pub fn materialize(iter: IntoIter<Key,usize>) -> Vec<(Key,usize)> { iter.collect() }
#[cfg(not(test))]
mod allocator {
use super::*;
struct CompareOnly;
extern "C" { fn malloc(n:usize)->*mut u8; fn sdallocx(p:*mut u8,n:usize,flags:i32); }
unsafe impl std::alloc::GlobalAlloc for CompareOnly {
 unsafe fn alloc(&self,l:std::alloc::Layout)->*mut u8 {malloc(l.size())}
 unsafe fn dealloc(&self,p:*mut u8,l:std::alloc::Layout){sdallocx(p,l.size(),0)}
}
#[global_allocator] static A:CompareOnly=CompareOnly;
}
#[cfg(test)]
mod tests {
 use super::*;
 use std::alloc::{GlobalAlloc,Layout,System};
 use std::collections::{BTreeMap,BTreeSet};
 use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering::SeqCst};
 static TRACK:AtomicBool=AtomicBool::new(false);
 static N:AtomicUsize=AtomicUsize::new(0);
 static PTR:[AtomicUsize;8192]=[const{AtomicUsize::new(0)};8192];
 static SIZE:[AtomicUsize;8192]=[const{AtomicUsize::new(0)};8192];
 static ALLOC:[AtomicBool;8192]=[const{AtomicBool::new(false)};8192];
 struct Audit;
 fn log(p:*mut u8,l:Layout,a:bool){if TRACK.load(SeqCst){let i=N.fetch_add(1,SeqCst);assert!(i<8192);PTR[i].store(p as usize,SeqCst);SIZE[i].store(l.size(),SeqCst);ALLOC[i].store(a,SeqCst);}}
 unsafe impl GlobalAlloc for Audit {
  unsafe fn alloc(&self,l:Layout)->*mut u8{let p=System.alloc(l);log(p,l,true);p}
  unsafe fn dealloc(&self,p:*mut u8,l:Layout){log(p,l,false);System.dealloc(p,l)}
 }
 #[global_allocator] static A:Audit=Audit;
 fn start(){N.store(0,SeqCst);TRACK.store(true,SeqCst);}
 fn stop()->Vec<(usize,usize,bool)>{TRACK.store(false,SeqCst);(0..N.load(SeqCst)).map(|i|(PTR[i].load(SeqCst),SIZE[i].load(SeqCst),ALLOC[i].load(SeqCst))).collect()}
 fn key(i:usize)->Key { Key{id:if i%2==0{i as u64}else{u64::MAX-i as u64},priority:[0,1,u32::MAX,1<<31][i%4]} }
 #[test]
 fn layouts(){
  assert_eq!(std::mem::size_of::<Key>(),16);assert_eq!(std::mem::offset_of!(Key,priority),8);
  assert_eq!(std::mem::size_of::<(Key,usize)>(),24);assert_eq!(std::mem::size_of::<IntoIter<Key,usize>>(),72);
 }
 #[test]
 fn consuming_materialization(){
  let mut fixtures=0;
  for n in [0,1,2,10,11,12,13,31,32,33,127,128,129,255,1024] {for mode in 0..5 {
   // An independent sorted row oracle is made before allocation tracking starts.
   let mut expected:Vec<_>=(0..n).map(|i|{let k=key(i);(k.id,k.priority,i^0xfeed)}).collect();expected.sort();
   start();let mut map=BTreeMap::new();for i in (0..n).rev(){map.insert(key(i),i^0xfeed);}
   let mut it=map.into_iter();
   let (front,back)=match mode {0=>(0,0),1=>(n/2,0),2=>(0,n/2),3=>(n/3,n/3),_=>(n,0)};
   for _ in 0..front{it.next();}for _ in 0..back{it.next_back();}
   let initial=stop();
   let mut live=BTreeSet::new();for (p,s,a) in initial {if a{assert!(live.insert((p,s)));}else{assert!(live.remove(&(p,s)));}}
   let expected=&expected[front..n-back];let remaining=expected.len();
   assert_eq!(it.len(),remaining);
   start();let result=materialize(it);let effects=stop();
   assert_eq!(result.len(),remaining);assert_eq!(result.capacity(),remaining);
   assert_eq!(result.iter().map(|(k,v)|(k.id,k.priority,*v)).collect::<Vec<_>>(),expected);
   let pointer=result.as_ptr() as usize;
   let allocs:Vec<_>=effects.iter().filter(|x|x.2).copied().collect();
   assert_eq!(allocs,if remaining==0{vec![]}else{vec![(pointer,remaining*24,true)]});
   let frees:Vec<_>=effects.iter().filter(|x|!x.2).map(|x|(x.0,x.1)).collect();
   assert_eq!(frees.len(),live.len());assert_eq!(frees.into_iter().collect::<BTreeSet<_>>(),live);
   assert!(live.iter().all(|x|x.0!=pointer));
   start();drop(result);let final_frees=stop();
   assert_eq!(final_frees,if remaining==0{vec![]}else{vec![(pointer,remaining*24,false)]});
   fixtures+=1;
  }}
  println!("{fixtures} tree-to-vector fixtures: exact contents/capacity, tree releases, disjoint output, final output release");
 }
}
