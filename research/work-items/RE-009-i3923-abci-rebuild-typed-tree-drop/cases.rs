use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;
use std::collections::BTreeMap;
struct Ledger { enabled: bool, live: [usize; 8192], allocs: usize, frees: usize, bad: bool }
thread_local! { static LEDGER: RefCell<Ledger> = const { RefCell::new(Ledger {
    enabled: false, live: [0;8192], allocs: 0, frees: 0, bad: false
}) }; }
struct CheckedSystem;
unsafe impl GlobalAlloc for CheckedSystem {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if matches!(l.size(), 456 | 552) && l.align() == 8 && !p.is_null() {
            let _ = LEDGER.try_with(|v| { let mut s=v.borrow_mut(); if s.enabled {
                if let Some(i)=s.live.iter().position(|&q| q==0) { s.live[i]=p as usize; s.allocs+=1; }
                else { s.bad=true; }
            }});
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        if matches!(l.size(), 456 | 552) && l.align() == 8 {
            let _ = LEDGER.try_with(|v| { let mut s=v.borrow_mut(); if s.enabled {
                if let Some(i)=s.live.iter().position(|&q| q==p as usize) { s.live[i]=0; s.frees+=1; }
                else { s.bad=true; }
            }});
        }
        unsafe { System.dealloc(p,l) }
    }
}
#[global_allocator] static TEST_ALLOCATOR: CheckedSystem = CheckedSystem;
fn begin() { LEDGER.with(|v| { let mut s=v.borrow_mut(); assert!(!s.enabled); assert!(s.live.iter().all(|&p|p==0)); s.allocs=0;s.frees=0;s.bad=false;s.enabled=true; }); }
fn end(n:usize) { LEDGER.with(|v| { let mut s=v.borrow_mut();s.enabled=false;
    assert!(!s.bad);assert_eq!(s.allocs,s.frees);assert!(s.live.iter().all(|&p|p==0));
    assert_eq!(s.allocs==0,n==0);
}); }
fn rows(n:usize,base:u64)->BTreeMap<u64,[u8;32]> { (0..n).map(|i|(base+i as u64, [i as u8;32])).collect() }
#[test]
fn complete_and_partial_history_destruction() {
    let mut cases=0;
    for n in [0,1,11,12,31,32,50,51,63,64,127,128,1024,4096] {
        for base in [0, 1u64<<63, u64::MAX-n as u64] {
            begin(); super::discard(rows(n,base)); end(n); cases+=1;
            for take in [0,1,n/2,n,n+1] {
                for mode in 0..3 {
                    begin();
                    let mut it=rows(n,base).into_iter(); let mut lo=0; let mut hi=n;
                    for step in 0..take {
                        let back=mode==1 || (mode==2 && step%2==1);
                        let got=if back {it.next_back()} else {it.next()};
                        let expected=if lo==hi {None} else {
                            let i=if back {hi-=1;hi} else {let i=lo;lo+=1;i};
                            Some((base+i as u64,[i as u8;32]))
                        };
                        assert_eq!(got,expected); assert_eq!(it.len(),hi-lo);
                    }
                    drop(it);end(n);cases+=1;
                }
            }
        }
    }
    assert_eq!(cases,672);
    println!("672 map/partial-iterator cases; all tracked 456/552-byte nodes freed exactly once");
}
