// MIT. Synthetic owned inputs only; no target code is linked or executed.
use std::{alloc::{GlobalAlloc, Layout, System}, collections::BTreeMap,
    sync::atomic::{AtomicUsize, Ordering::SeqCst}};
use probe::collect_names;
struct Counted;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);
static LAST: AtomicUsize = AtomicUsize::new(0);
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() { LIVE.fetch_add(l.size(),SeqCst); ALLOCS.fetch_add(1,SeqCst); LAST.store(l.size(),SeqCst); }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size(),SeqCst); unsafe { System.dealloc(p,l); }
    }
}
#[global_allocator] static A: Counted = Counted;
fn case(n: usize, front: usize, back: usize, key_pos: usize) {
    let before = LIVE.load(SeqCst);
    {
        let mut map = BTreeMap::new();
        for i in (0..n).rev() {
            let mut key = [0x80;20];
            key[key_pos] = (i >> 8) as u8;
            key[key_pos+1] = i as u8;
            let value = match i%5 { 0 => String::new(), 1 => "\0é".to_string(),
                2 => "x".repeat(100), 3 => "y".repeat(101), _ => format!("value-{i}") };
            map.insert(key,value);
        }
        let expected: Vec<_> = map.iter().skip(front).take(n-front-back)
            .map(|(k,v)| (*k,v.clone(),v.as_ptr() as usize,v.capacity())).collect();
        let mut input = map.into_iter();
        for _ in 0..front { drop(input.next().unwrap()); }
        for _ in 0..back { drop(input.next_back().unwrap()); }
        let count = n-front-back;
        assert_eq!(input.len(), count);
        assert_eq!(size_of_val(&input),72);
        // Only the initialized count word of this authored Rust object is read.
        assert_eq!(unsafe { ((&input as *const _ as *const u8).add(64) as *const usize).read() }, count);
        let allocations = ALLOCS.load(SeqCst);
        let got = collect_names(input);
        assert_eq!(ALLOCS.load(SeqCst)-allocations, usize::from(count!=0), "single exact allocation");
        if count!=0 { assert_eq!(LAST.load(SeqCst),48*count); }
        assert_eq!(got.len(),count);
        assert_eq!(got.capacity(),count);
        assert_eq!(size_of::<([u8;20],String)>(),48);
        let words: [usize;3] = unsafe { std::mem::transmute_copy(&got) };
        assert_eq!(words,[count,got.as_ptr() as usize,count]);
        if count==0 { assert_eq!(got.as_ptr() as usize,8); }
        for ((key,value),(ek,ev,ptr,cap)) in got.iter().zip(&expected) {
            assert_eq!(key,ek); assert_eq!(value,ev);
            assert_eq!(value.as_ptr() as usize,*ptr,"allocation must move");
            assert_eq!(value.capacity(),*cap);
        }
    }
    assert_eq!(LIVE.load(SeqCst),before,"all input nodes, strings and output released");
}
fn main() {
    // Allocation bound is checked without attempting enormous allocations.
    let max_rows = 0x2aaaaaaaaaaaaaausize;
    assert_eq!(max_rows, (isize::MAX as usize)/48);
    for n in [0,1,max_rows-1,max_rows,max_rows+1,usize::MAX] {
        assert_eq!(Layout::array::<([u8;20],String)>(n).is_ok(), n<=max_rows);
    }
    let mut cases=0;
    for n in 0..=32 { for front in 0..=n { for back in 0..=n-front {
        case(n,front,back,0); cases+=1;
    }}}
    for n in [33,63,64,65,127,128,129,255,256,257,1024] {
        for front in [0,1,n/2,n-1,n] { for back in [0,(n-front)/2,n-front] {
            for pos in [0,5,10,18] { case(n,front,back,pos); cases+=1; }
        }}
    }
    // Every byte position participates in ordering, including high-bit bytes.
    for pos in 0..19 { case(300,7,11,pos); cases+=1; }
    println!("PASS {cases} owned collector cases; exact allocation, partial front/back, pointer transfer, cleanup and ABI controls");
}
