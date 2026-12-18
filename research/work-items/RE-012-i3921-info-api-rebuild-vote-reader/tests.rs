// MIT. Only independent Rust and controlled helper doubles execute.
#[path="candidate.rs"] mod candidate;
use candidate::*;
use std::sync::Mutex;
static STATE: Mutex<(usize,usize,usize,usize,Option<[usize;9]>)> = Mutex::new((0,0,0,0,None));
#[unsafe(no_mangle)]
fn collect(c: &mut Cursor) -> Rows {
    let mut s=STATE.lock().unwrap(); s.4=Some(c.0);
    let mode=s.1;let n=s.0;drop(s);
    if mode==1 { panic!("collector fixture"); }
    Rows{capacity:87,pointer:0x12340,length:n}
}
#[unsafe(no_mangle)]
fn small_sort(p:usize,n:usize) { sort(p,n,1); }
#[unsafe(no_mangle)]
fn large_sort(p:usize,n:usize,c:&mut *mut u8) { assert!(!c.is_null());sort(p,n,2); }
fn sort(p:usize,n:usize,which:usize) {
    let mut s=STATE.lock().unwrap();assert_eq!((p,n),(0x12340,s.0));s.2=which;
    let mode=s.1;drop(s);if mode==2 {panic!("sort fixture");}
}
#[unsafe(no_mangle)]
fn release(r:&mut Rows) { assert_eq!((r.capacity,r.pointer),(87,0x12340));STATE.lock().unwrap().3+=1; }
#[test]
fn ring_boundaries() {
    for cap in 1..=32usize {for head in 0..2*cap {for len in 0..=cap {
        let c=cursor(&[cap,0x10000,head,len]).0;
        let start=if len==0 {0}else{head%cap};
        let first=len.min(cap-start);let second=len-first;
        let p=|i| 0x10000+i*304;
        assert_eq!(c,[2,p(start),p(start+first),p(0),p(second),0,p(start+first),p(0),second]);
    }}}
    assert_eq!(cursor(&[0,8,usize::MAX,0]).0,[2,8,8,8,8,0,8,8,0]);
    // Address arithmetic is wrapping; no row memory is dereferenced here.
    let b=usize::MAX-10;
    assert_eq!(cursor(&[4,b,3,2]).0,[2,b.wrapping_add(912),b.wrapping_add(1216),b,b.wrapping_add(304),0,b.wrapping_add(1216),b,1]);
}
#[test]
fn tree_boundaries() {
    let tag=1usize<<63;
    assert_eq!(cursor(&[tag,0,99,usize::MAX]).0,[0,0,0,99,0,0,0,99,0]);
    for count in [0,1,usize::MAX] {assert_eq!(cursor(&[tag,0x4440,9,count]).0,[1,0,0x4440,9,1,0,0x4440,9,count]);}
    // The sentinel is exactly MIN, not every high-bit-set value.
    assert_eq!(cursor(&[usize::MAX,8,0,0]).0,[2,8,8,8,8,0,8,8,0]);
}
#[test]
fn reader_sort_and_unwind() {
    let snapshot=Snapshot{prefix:[0;0x4bc8],state:[8,0x1000,7,2]};
    assert_eq!(std::mem::offset_of!(Snapshot,state),0x4bc8);
    assert_eq!(std::mem::size_of::<Rows>(),24);
    for n in [0,1,2,20,21,22,usize::MAX] {
        *STATE.lock().unwrap()=(n,0,0,0,None);
        let rows=unsafe{vote_reader(&snapshot)};
        assert_eq!((rows.capacity,rows.pointer,rows.length),(87,0x12340,n));
        let s=STATE.lock().unwrap();assert_eq!(s.4,Some(cursor(&snapshot.state).0));assert_eq!(s.2,if n<2 {0}else if n<21 {1}else{2});assert_eq!(s.3,0);drop(s);
        drop(rows);assert_eq!(STATE.lock().unwrap().3,1);
    }
    for n in [2,20,21,usize::MAX] {
        *STATE.lock().unwrap()=(n,2,0,0,None);
        assert!(std::panic::catch_unwind(||unsafe{vote_reader(&snapshot)}).is_err());
        assert_eq!(STATE.lock().unwrap().3,1);
    }
    *STATE.lock().unwrap()=(21,1,0,0,None);
    assert!(std::panic::catch_unwind(||unsafe{vote_reader(&snapshot)}).is_err());
    assert_eq!(STATE.lock().unwrap().3,0);
}
