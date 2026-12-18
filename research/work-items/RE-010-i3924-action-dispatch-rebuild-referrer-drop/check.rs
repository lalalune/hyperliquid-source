// MIT. Execute only independent Rust with a System-backed allocation ledger.
#[path="probe.rs"] mod probe;
use probe::{History, Row};
use std::{alloc::{GlobalAlloc, Layout, System}, collections::{BTreeMap,VecDeque}, mem::{ManuallyDrop,size_of,offset_of}, sync::atomic::{AtomicBool,AtomicUsize,Ordering::SeqCst}};
static TRACK: AtomicBool=AtomicBool::new(false);
static BAD: AtomicBool=AtomicBool::new(false);
static COUNT: AtomicUsize=AtomicUsize::new(0);
static FREES: AtomicUsize=AtomicUsize::new(0);
static FIRST: AtomicUsize=AtomicUsize::new(0);
static PTRS: [AtomicUsize;4096]=[const {AtomicUsize::new(0)};4096];
static SIZES: [AtomicUsize;4096]=[const {AtomicUsize::new(0)};4096];
struct Audit;
unsafe impl GlobalAlloc for Audit {
    unsafe fn alloc(&self,l:Layout)->*mut u8 {
        let p=unsafe{System.alloc(l)};
        if TRACK.load(SeqCst) && !p.is_null() {
            let slot=PTRS.iter().position(|x|x.load(SeqCst)==0).unwrap();
            PTRS[slot].store(p as usize,SeqCst); SIZES[slot].store(l.size(),SeqCst); COUNT.fetch_add(1,SeqCst);
        } p
    }
    unsafe fn dealloc(&self,p:*mut u8,l:Layout) {
        if TRACK.load(SeqCst) {
            if let Some(i)=PTRS.iter().position(|x|x.load(SeqCst)==p as usize) {
                if SIZES[i].load(SeqCst)!=l.size(){BAD.store(true,SeqCst);}
                PTRS[i].store(0,SeqCst);COUNT.fetch_sub(1,SeqCst);
                if FREES.fetch_add(1,SeqCst)==0 {FIRST.store(p as usize,SeqCst);}
            } else { BAD.store(true,SeqCst); }
        }
        unsafe{System.dealloc(p,l)}
    }
}
#[global_allocator] static ALLOC: Audit=Audit;
fn key(i:usize)->[u8;20] {let mut a=[0;20];a[..8].copy_from_slice(&(i as u64).to_be_bytes());a}
fn main(){
    assert_eq!(size_of::<Row>(),104); assert_eq!(size_of::<History>(),32);
    assert_eq!(offset_of!(Row,code),24);assert_eq!(offset_of!(Row,history),48);assert_eq!(offset_of!(Row,counters),80);
    let mut cases=0;
    for tree in [false,true] { for n in [0,1,2,10,11,12,31,32,63,64,65,127,128,1024] {
      for head in [0,1,3,17] {for text in [0,1,100,101,4096] { for reserve in [false,true] {
        assert_eq!(COUNT.load(SeqCst),0);BAD.store(false,SeqCst);
        TRACK.store(true,SeqCst);
        let mut code=String::with_capacity(if reserve {text+31}else{text});code.extend(std::iter::repeat_n('x',text));
        let code_pointer=code.as_ptr() as usize;let has_code=code.capacity()!=0;
        let history=if tree {
          let mut map=BTreeMap::new();for i in 0..n {map.insert(key(i),[i as u32,0,u32::MAX]);}History::Tree(map)
        } else {
          let mut q=VecDeque::with_capacity(if reserve {n+17}else{n});
          for i in 0..n {q.push_back((key(i),[i as u32,0,u32::MAX]));}
          if n!=0 {for _ in 0..head {let v=q.pop_front().unwrap();q.push_back(v);}}
          History::Compact(q)
        };
        let mut row=ManuallyDrop::new(Row{key:[0xa5;24],code,history,counters:[u64::MAX,0,0x8000000000000000]});
        // Reading only initialized words; no padding or inactive enum payload.
        let rowp=(&mut *row) as *mut Row;
        let first=unsafe{(std::ptr::addr_of!((*rowp).history) as *const usize).read()};
        if tree {assert_eq!(first,1usize<<63);}else{assert!(first<1usize<<63);}
        FREES.store(0,SeqCst);FIRST.store(0,SeqCst);
        unsafe{probe::referrer_destructor()(rowp)};
        assert_eq!(COUNT.load(SeqCst),0,"leaked allocation");assert!(!BAD.load(SeqCst));
        if has_code{assert_eq!(FIRST.load(SeqCst),code_pointer,"code must release first");}
        assert_eq!(unsafe{std::ptr::addr_of!((*rowp).key).read()},[0xa5;24]);
        assert_eq!(unsafe{std::ptr::addr_of!((*rowp).counters).read()},[u64::MAX,0,0x8000000000000000]);
        TRACK.store(false,SeqCst);cases+=1;
      }}}
    }}
    println!("PASS {cases} owned-drop fixtures: all allocations released exactly once; code first; opaque fields unchanged");
}
