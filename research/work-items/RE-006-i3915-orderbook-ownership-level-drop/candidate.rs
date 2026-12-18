// SPDX-License-Identifier: MIT
// Independent layout-equivalent reconstruction; original type names are unknown.
use std::collections::{BTreeMap, VecDeque};
use std::mem::ManuallyDrop;
#[derive(Eq, PartialEq, Ord, PartialOrd)]
#[repr(C)]
pub struct Key { pub priority: u32, pub id: u64 }
pub enum Index { Ring(VecDeque<(Key,usize)>), Tree(BTreeMap<Key, usize>) }
#[repr(C)]
pub struct Level {
    pub links: [u64; 6],
    pub queue: VecDeque<[u64;4]>,
    pub index: ManuallyDrop<Index>,
    pub totals: [u64;2],
}
impl Drop for Level {
    fn drop(&mut self) {
        #[cfg(test)]
        if tests::FAIL.swap(false, std::sync::atomic::Ordering::SeqCst) { panic!("injected index unwind"); }
        unsafe { ManuallyDrop::drop(&mut self.index) }
    }
}
#[no_mangle]
pub unsafe fn release_level(p: *mut Level) { std::ptr::drop_in_place(p); }
#[cfg(not(test))]
mod allocator {
    use std::alloc::{GlobalAlloc, Layout};
    struct CompareOnly;
    extern "C" { fn sdallocx(p: *mut u8, size: usize, flags: i32); }
    unsafe impl GlobalAlloc for CompareOnly {
        unsafe fn alloc(&self, _: Layout) -> *mut u8 { std::ptr::null_mut() }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { sdallocx(p,l.size(),0); }
    }
    #[global_allocator] static A: CompareOnly = CompareOnly;
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::sync::atomic::{AtomicBool,AtomicUsize,Ordering::SeqCst};
    pub static FAIL: AtomicBool = AtomicBool::new(false);
    static TRACK: AtomicBool = AtomicBool::new(false);
    static N: AtomicUsize = AtomicUsize::new(0);
    static PTR: [AtomicUsize;8192] = [const { AtomicUsize::new(0) };8192];
    static SIZE: [AtomicUsize;8192] = [const { AtomicUsize::new(0) };8192];
    static ALLOC: [AtomicBool;8192] = [const { AtomicBool::new(false) };8192];
    fn log(p:*mut u8,l:Layout,a:bool) {
        if TRACK.load(SeqCst) {
            let i=N.fetch_add(1,SeqCst);
            if i<8192 { PTR[i].store(p as usize,SeqCst); SIZE[i].store(l.size(),SeqCst); ALLOC[i].store(a,SeqCst); }
        }
    }
    struct Audit;
    unsafe impl GlobalAlloc for Audit {
        unsafe fn alloc(&self,l:Layout)->*mut u8 { let p=System.alloc(l);log(p,l,true);p }
        unsafe fn dealloc(&self,p:*mut u8,l:Layout) { log(p,l,false);System.dealloc(p,l); }
    }
    #[global_allocator] static A: Audit=Audit;
    fn start() { N.store(0,SeqCst);TRACK.store(true,SeqCst); }
    fn stop()->Vec<(usize,usize,bool)> { TRACK.store(false,SeqCst);let n=N.load(SeqCst);assert!(n<8192);(0..n).map(|i|(PTR[i].load(SeqCst),SIZE[i].load(SeqCst),ALLOC[i].load(SeqCst))).collect() }
    fn queue(n:usize,cap:usize)->VecDeque<[u64;4]> {
        let mut q=VecDeque::with_capacity(cap);
        for i in 0..n {q.push_back([i as u64;4]);}
        for _ in 0..n/2 {let v=q.pop_front().unwrap();q.push_back(v);}
        q
    }
    fn level(tree:bool,n:usize,cap:usize,qn:usize,qcap:usize)->Level {
        let idx=if tree {
            let mut t=BTreeMap::new();for i in 0..n {t.insert(Key{priority:(i%3) as u32,id:i as u64},i);}
            Index::Tree(t)
        } else {
            let mut q=VecDeque::with_capacity(cap);
            for i in 0..n {q.push_back((Key{priority:(i%3) as u32,id:i as u64},i));}
            for _ in 0..n/2 {let v=q.pop_front().unwrap();q.push_back(v);}
            Index::Ring(q)
        };
        Level{links:[u64::MAX;6],queue:queue(qn,qcap),index:ManuallyDrop::new(idx),totals:[u64::MAX;2]}
    }
    #[test]
    fn native_layout_and_niches() {
        assert_eq!(std::mem::size_of::<Level>(),0x80);
        assert_eq!(std::mem::offset_of!(Level,queue),0x30);
        assert_eq!(std::mem::offset_of!(Level,index),0x50);
        assert_eq!(std::mem::size_of::<(Key,usize)>(),24);
        for tree in [false,true] {
            let v=level(tree,0,7,0,9);
            let p=&v as *const Level as *const u64;
            unsafe {
                assert_eq!(*p.add(6),v.queue.capacity() as u64);
                assert_eq!(*p.add(10),if tree {1<<63} else {7});
                if tree {assert_eq!(*p.add(11),0);}
            }
        }
    }
    #[test]
    fn all_owned_allocations_once_index_before_queue() {
        let mut cases=0;
        for tree in [false,true] { for n in [0,1,2,11,12,63,256] { for reserve in [0,7] {for qn in [0,1,17] { for qr in [0,9] {
            start();let mut v=ManuallyDrop::new(level(tree,n,n+reserve,qn,qn+qr));let events=stop();
            let mut live=std::collections::BTreeMap::new();
            for (p,s,a) in events { if a {assert!(live.insert(p,s).is_none());} else {assert_eq!(live.remove(&p),Some(s));} }
            let qp=v.queue.as_slices();let _=qp;
            let qptr=unsafe { *((&v.queue as *const VecDeque<[u64;4]> as *const usize).add(1)) };
            let qcap=v.queue.capacity();
            start();unsafe {release_level(&mut *v)};let freed=stop();
            assert_eq!(freed.len(),live.len());
            for &(p,s,a) in &freed {assert!(!a);assert_eq!(live.remove(&p),Some(s));}
            assert!(live.is_empty());
            if qcap>0 {assert_eq!(freed.last(),Some(&(qptr,qcap*32,false)));}
            assert_eq!(v.links,[u64::MAX;6]);assert_eq!(v.totals,[u64::MAX;2]);
            cases+=1;
        }}}}}
        assert_eq!(cases,168);
    }
    #[test]
    fn queue_guard_on_index_unwind() {
        let mut v=ManuallyDrop::new(level(false,5,9,2,13));
        let qp=unsafe { *((&v.queue as *const VecDeque<[u64;4]> as *const usize).add(1)) };
        FAIL.store(true,SeqCst);start();
        let r=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{release_level(&mut *v)}));
        let events=stop();assert!(r.is_err());
        assert_eq!(events.iter().filter(|&&(p,_,a)|p==qp&&!a).count(),1);
        assert!(events.contains(&(qp,13*32,false)));
        // Injection occurs before index destruction; reclaim the test's retained index.
        unsafe {ManuallyDrop::drop(&mut v.index)};
    }
}
