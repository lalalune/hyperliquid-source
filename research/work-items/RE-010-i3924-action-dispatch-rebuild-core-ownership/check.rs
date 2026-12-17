// SPDX-License-Identifier: MIT
extern crate probe;
use probe::{Owned, Pair, NONE};
use std::{cell::RefCell, ptr};
#[derive(Default)]
struct Trace { old: usize, released: Vec<(usize,usize,usize)>, inserted: Vec<u8>, removed: bool, comparisons: Vec<Vec<u8>>, tree: Vec<Owned>, cursor: usize, seed: Vec<usize>, key: Vec<u8> }
thread_local! { static TRACE: RefCell<Trace> = RefCell::new(Trace::default()); }
#[unsafe(no_mangle)]
unsafe extern "C" fn release_bytes(p:*mut u8,n:usize,t:usize) { TRACE.with(|x|x.borrow_mut().released.push((p as usize,n,t))); }
unsafe fn old_result(out:*mut Owned, key:*const u8, remove:bool) {
    TRACE.with(|x| {let mut t=x.borrow_mut();t.key=unsafe{std::slice::from_raw_parts(key,20)}.to_vec();t.removed=remove;unsafe{ptr::addr_of_mut!((*out).capacity).write(t.old);if t.old!=0 && t.old!=NONE{ptr::addr_of_mut!((*out).data).write(0x1230 as *mut u8);}};});
}
#[unsafe(no_mangle)]
unsafe extern "C" fn remove_name(out:*mut Owned,_map:*mut usize,key:*const u8) {unsafe{old_result(out,key,true)};}
#[unsafe(no_mangle)]
unsafe extern "C" fn insert_name(out:*mut Owned,_map:*mut usize,key:*const u8,value:*const Owned) {
    unsafe{old_result(out,key,false)};
    TRACE.with(|x|x.borrow_mut().inserted=unsafe{std::slice::from_raw_parts((*value).data,(*value).len)}.to_vec());
}
#[unsafe(no_mangle)]
unsafe extern "C" fn compare_bytes(a:*const u8,b:*const u8,n:usize)->i32 {
    let a=unsafe{std::slice::from_raw_parts(a,n)};let b=unsafe{std::slice::from_raw_parts(b,n)};
    TRACE.with(|x|x.borrow_mut().comparisons.push(a.to_vec()));i32::from(a!=b)
}
#[unsafe(no_mangle)]
unsafe extern "C" fn next_tree(iter:*mut usize)->Pair {
    TRACE.with(|x| {let mut t=x.borrow_mut();if t.cursor==0 {t.seed=unsafe{std::slice::from_raw_parts(iter,9)}.to_vec();}
        if t.cursor==t.tree.len(){Pair{key:ptr::null(),value:ptr::null()}} else {let value=&t.tree[t.cursor] as *const Owned;t.cursor+=1;Pair{key:1 as *const u8,value}}
    })
}
#[repr(C)]
struct Row { key:[u8;20], pad:u32, value:Owned }
fn invoke(state:&mut [usize], name:&mut [u8], cap:usize, old:usize, expected:u16, transfer:bool) {
    TRACE.with(|x|x.borrow_mut().old=old);
    let input=Owned{capacity:cap,data:name.as_mut_ptr(),len:name.len()};let key=[0x45;20];let mut out=[0xa5u16;56];
    let returned=unsafe{probe::display_core(out.as_mut_ptr(),state.as_mut_ptr().cast(),key.as_ptr(),&input)};
    assert_eq!(returned,out.as_mut_ptr());assert_eq!(out[0],expected);assert!(out[1..].iter().all(|x|*x==0xa5));
    assert_eq!(input.capacity,cap);assert_eq!(input.len,name.len());assert_eq!(input.data,name.as_mut_ptr());
    TRACE.with(|x| {let t=x.borrow();let mut release=Vec::new();
        if (transfer||name.is_empty()) && old!=0 && old!=NONE {release.push((0x1230,old,0));}
        if !transfer && cap!=0 {release.push((name.as_mut_ptr() as usize,cap,0));}
        assert_eq!(t.released,release);assert_eq!(t.removed,name.is_empty());
        if transfer||name.is_empty(){assert_eq!(t.key,key);}
        if transfer{assert_eq!(t.inserted,name);}else{assert!(t.inserted.is_empty());}
    });
}
#[test]
fn ownership_and_boundaries() {
    for len in 0..=22 {for old in [0,1,31,NONE] {for cap in [0,40,NONE] {
        TRACE.with(|x|*x.borrow_mut()=Trace::default());let mut state=vec![0usize;0x3f88/8+4];
        let mut name=vec![b'x';len];let expected=if len==0{0x1a2}else if len<3{0xe3}else if len>20{0xe2}else{0x1a2};
        invoke(&mut state,&mut name,cap,old,expected,(3..=20).contains(&len));
    }}}
    // Rejected lengths do not access state/key: null pointers are intentional.
    for len in [1,2,21,usize::MAX] {let input=Owned{capacity:0,data:ptr::null_mut(),len};let mut out=[0xa5u16;56];
        unsafe{probe::display_core(out.as_mut_ptr(),ptr::null_mut(),ptr::null(),&input)};
        assert_eq!(out[0],if len<3{0xe3}else{0xe2});assert!(out[1..].iter().all(|x|*x==0xa5));
    }
}
#[test]
fn wrapped_compact_scan() {
    assert_eq!(std::mem::size_of::<Row>(),48);assert_eq!(std::mem::offset_of!(Row,value),24);
    for capacity in 1..=8 {for head in 0..capacity*2 {for count in 0..=capacity {for hit in 0..=count {
        TRACE.with(|x|*x.borrow_mut()=Trace::default());
        let mut values:Vec<Vec<u8>>=(0..capacity).map(|i|vec![b'a'+i as u8;3]).collect();
        let mut rows:Vec<Row>=values.iter_mut().map(|s|Row{key:[0;20],pad:0,value:Owned{capacity:3,data:s.as_mut_ptr(),len:3}}).collect();
        let start=head%capacity;let mut name=if hit<count{values[(start+hit)%capacity].clone()}else{vec![b'z';3]};
        let mut state=vec![0usize;0x3f88/8+4];state[0x3f88/8..].copy_from_slice(&[capacity,rows.as_mut_ptr() as usize,head,count]);
        invoke(&mut state,&mut name,7,31,if hit<count{0xe4}else{0x1a2},hit==count);
        TRACE.with(|x| {let t=x.borrow();let visits=if hit<count{hit+1}else{count};let expected:Vec<_>=(0..visits).map(|i|values[(start+i)%capacity].clone()).collect();assert_eq!(t.comparisons,expected);});
    }}}}
}
#[test]
fn tree_seed_length_filter_and_early_stop() {
    for root in [0,0x5000] {for hit in [false,true] {
        TRACE.with(|x|*x.borrow_mut()=Trace::default());let mut values=[b"xx".to_vec(),b"foo".to_vec(),b"bar".to_vec()];
        if root!=0 {TRACE.with(|x|x.borrow_mut().tree=values.iter_mut().map(|s|Owned{capacity:s.len(),data:s.as_mut_ptr(),len:s.len()}).collect());}
        let mut state=vec![0usize;0x3f88/8+4];state[0x3f88/8..].copy_from_slice(&[NONE,root,4,3]);
        let mut name=if hit{b"foo".to_vec()}else{b"FOO".to_vec()};let duplicate=root!=0&&hit;
        invoke(&mut state,&mut name,8,NONE,if duplicate{0xe4}else{0x1a2},!duplicate);
        TRACE.with(|x| {let t=x.borrow();let p=usize::from(root!=0);assert_eq!(t.seed,vec![p,0,root,4,p,0,root,4,if root==0{0}else{3}]);
            assert_eq!(t.comparisons.len(),if root==0{0}else if hit{1}else{2});
        });
    }}
}
