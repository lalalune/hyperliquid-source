// SPDX-License-Identifier: MIT
// Independent native-layout representative; private type names remain unknown.
use std::collections::{BTreeMap, VecDeque};
#[derive(Eq,PartialEq,Ord,PartialOrd)]
#[repr(C)]
pub struct Key { pub priority: u32, pub id: u64 }
pub enum Index { Ring(VecDeque<(Key,usize)>), Tree(BTreeMap<Key,usize>) }
#[repr(C)]
pub struct Level {
    pub links: [u64;6],
    pub queue: VecDeque<[u64;4]>,
    pub index: Index,
    pub totals: [u64;2],
}
#[no_mangle]
pub fn reset_priority(level: &mut Level) {
    level.index = Index::Ring(VecDeque::new());
    level.queue.clear();
}
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc,Layout};
    struct CompareOnly;
    extern "C" { fn sdallocx(p: *mut u8,size:usize,flags:i32); }
    unsafe impl GlobalAlloc for CompareOnly {
        unsafe fn alloc(&self,_:Layout)->*mut u8 { std::ptr::null_mut() }
        unsafe fn dealloc(&self,p:*mut u8,l:Layout) { sdallocx(p,l.size(),0); }
    }
    #[global_allocator] static A: CompareOnly=CompareOnly;
}
#[cfg(test)]
impl Drop for Index {
    fn drop(&mut self) {
        if tests::FAIL.swap(false,std::sync::atomic::Ordering::SeqCst) {
            panic!("injected index-drop unwind");
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{GlobalAlloc,Layout,System};
    use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering::SeqCst};
    pub static FAIL:AtomicBool=AtomicBool::new(false);
    static TRACK:AtomicBool=AtomicBool::new(false);
    static N:AtomicUsize=AtomicUsize::new(0);
    static PTR:[AtomicUsize;8192]=[const{AtomicUsize::new(0)};8192];
    static SIZE:[AtomicUsize;8192]=[const{AtomicUsize::new(0)};8192];
    static ALLOC:[AtomicBool;8192]=[const{AtomicBool::new(false)};8192];
    struct Audit;
    fn log(p:*mut u8,l:Layout,a:bool) {
        if TRACK.load(SeqCst) {let i=N.fetch_add(1,SeqCst);if i<8192 {
            PTR[i].store(p as usize,SeqCst);SIZE[i].store(l.size(),SeqCst);ALLOC[i].store(a,SeqCst);
        }}
    }
    unsafe impl GlobalAlloc for Audit {
        unsafe fn alloc(&self,l:Layout)->*mut u8 {let p=System.alloc(l);log(p,l,true);p}
        unsafe fn dealloc(&self,p:*mut u8,l:Layout) {log(p,l,false);System.dealloc(p,l)}
    }
    #[global_allocator] static A:Audit=Audit;
    fn start(){N.store(0,SeqCst);TRACK.store(true,SeqCst);}
    fn stop()->Vec<(usize,usize,bool)> {
        TRACK.store(false,SeqCst);let n=N.load(SeqCst);assert!(n<8192);
        (0..n).map(|i|(PTR[i].load(SeqCst),SIZE[i].load(SeqCst),ALLOC[i].load(SeqCst))).collect()
    }
    fn make(tree:bool,n:usize,cap:usize,qn:usize,qcap:usize)->Level {
        let index=if tree {
            let mut t=BTreeMap::new();for i in 0..n {t.insert(Key{priority:(i%3)as u32,id:i as u64},i);}
            Index::Tree(t)
        }else{
            let mut q=VecDeque::with_capacity(cap);
            for i in 0..n {q.push_back((Key{priority:(i%3)as u32,id:i as u64},i));}
            for _ in 0..n/2 {let v=q.pop_front().unwrap();q.push_back(v);}
            Index::Ring(q)
        };
        let mut queue=VecDeque::with_capacity(qcap);
        for i in 0..qn {queue.push_back([i as u64;4]);}
        for _ in 0..qn/2 {let v=queue.pop_front().unwrap();queue.push_back(v);}
        Level{links:[0xabc;6],queue,index,totals:[0xdef;2]}
    }
    fn empty_index(l:&Level){match &l.index {Index::Ring(q)=>{assert!(q.is_empty());assert_eq!(q.capacity(),0)},_=>panic!("tree retained")}}
    #[test]
    fn native_layout(){
        assert_eq!(std::mem::size_of::<Level>(),0x80);
        assert_eq!(std::mem::offset_of!(Level,queue),0x30);
        assert_eq!(std::mem::offset_of!(Level,index),0x50);
        assert_eq!(std::mem::size_of::<(Key,usize)>(),24);
        for tree in [false,true] {let l=make(tree,0,0,0,0);let w=unsafe{std::slice::from_raw_parts((&l.index as *const Index).cast::<u64>(),2)};
            assert_eq!(w[0],if tree{1<<63}else{0});if !tree{assert_eq!(w[1],8);}}
    }
    #[test]
    fn index_released_queue_retained(){
        let mut fixtures=0;
        for tree in [false,true] {for (n,cap) in [(0,0),(0,7),(1,1),(2,7),(7,7),(32,40),(128,150)] {
          for (qn,qcap) in [(0,0),(0,9),(1,1),(4,9),(9,9),(31,40)] {
            start();let mut l=make(tree,n,cap,qn,qcap);let allocations=stop();
            assert!(allocations.iter().all(|e|e.2));let actual_cap=l.queue.capacity();
            // Ring buffer +0x38 is the stable allocation pointer, even when wrapped.
            let qp=unsafe{*((&l as *const Level).cast::<u64>().add(7))} as usize;
            start();reset_priority(&mut l);let frees=stop();
            empty_index(&l);assert_eq!(l.queue.capacity(),actual_cap);assert!(l.queue.is_empty());
            assert_eq!(l.links,[0xabc;6]);assert_eq!(l.totals,[0xdef;2]);
            assert_eq!(unsafe{*((&l as *const Level).cast::<u64>().add(8))},0);
            assert!(frees.iter().all(|e|!e.2&&e.0!=qp));
            let expected:std::collections::BTreeSet<_>=allocations.iter().filter(|e|e.0!=qp).map(|e|(e.0,e.1)).collect();
            assert_eq!(frees.iter().map(|e|(e.0,e.1)).collect::<std::collections::BTreeSet<_>>(),expected);
            assert_eq!(frees.len(),expected.len());
            start();reset_priority(&mut l);assert!(stop().is_empty());
            start();drop(l);let last=stop();
            assert_eq!(last,if actual_cap==0{vec![]}else{vec![(qp,actual_cap*32,false)]});
            fixtures+=1;
          }
        }}
        assert_eq!(fixtures,84);
    }
    #[test]
    fn unwind_installs_empty_index_but_preserves_queue(){
        for tree in [false,true] {
            let mut l=make(tree,32,40,9,12);let before=l.queue.clone();let cap=l.queue.capacity();
            FAIL.store(true,SeqCst);
            let r=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||reset_priority(&mut l)));
            assert!(r.is_err());empty_index(&l);assert_eq!(l.queue,before);assert_eq!(l.queue.capacity(),cap);
            assert_eq!(l.links,[0xabc;6]);assert_eq!(l.totals,[0xdef;2]);
            reset_priority(&mut l);assert!(l.queue.is_empty());
        }
    }
}
