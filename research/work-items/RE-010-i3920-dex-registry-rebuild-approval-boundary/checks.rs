use super::*;
use std::sync::atomic::{AtomicUsize,Ordering};
static CALLS: AtomicUsize=AtomicUsize::new(0);
#[no_mangle]
fn tree_search(root:usize,height:usize,user:&[u8;20])->Search {
    CALLS.fetch_add(1,Ordering::Relaxed);
    assert_eq!(height,7);
    Search {miss:u64::from_le_bytes(user[0..8].try_into().unwrap()),node:root as *const u8,height,index:user[8] as usize}
}
#[no_mangle]
fn ring_search(_: &Rows,user:&[u8;20])->RingSearch {
    CALLS.fetch_add(1,Ordering::Relaxed);
    RingSearch {miss:user[0] as usize,index:user[8] as usize}
}
#[no_mangle]
fn no_dex()->! { panic!("native bounds boundary") }
fn row()->House { House {prefix:[0;0x378],kind:0,gap:[0;0x88],rows:Rows{capacity:0,pointer:0,head:0,length:0},tail:[0;0xe8]} }
fn output()->Output {Output{tag:0xeeee,class:0xa5,rest:[0xa5;109]}}
fn oracle(flag:u8,reducing:bool)->(u16,u8) {
    match (flag,reducing) { (2,_) => (0x19d,0xa5), (f,false) if f%2==1 =>(0x120,0xa5), _=>(0x1a2,0) }
}
unsafe fn check(h:&House,user:&[u8;20],reducing:bool,expected:(u16,u8)) {
    let desc=Houses{capacity:1,pointer:h,length:1};let mut out=output();
    let p=approval(&mut out,user,0,&desc,reducing);
    assert_eq!(p,&mut out as *mut _);assert_eq!((out.tag,out.class),expected);assert_eq!(out.rest,[0xa5;109]);
}
#[test]
fn boundary_matrix() { unsafe {
    assert_eq!(std::mem::size_of::<House>(),0x510);
    assert_eq!(std::mem::offset_of!(House,rows),0x408);
    assert_eq!(std::mem::size_of::<Output>(),112);
    let mut h=row(); let mut user=[0;20];let mut count=0;
    for cap in 1..=12 { for head in 0..cap {for idx in 0..cap {
        let mut storage=vec![0x55;(cap+1)*22];
        h.rows=Rows{capacity:cap,pointer:storage.as_ptr() as usize,head,length:cap};user[8]=idx as u8;
        for flag in 0..=255u8 {storage[((head+idx)%cap)*22+20]=flag;
            for reducing in [false,true] {check(&h,&user,reducing,oracle(flag,reducing));count+=1}
        }
        user[8]=cap as u8;check(&h,&user,false,(0x19d,0xa5));
        user[8]=idx as u8;user[0]=1;check(&h,&user,false,(0x19d,0xa5));user[0]=0;
    }}}
    let mut tree=[0x55;0x100];h.rows=Rows{capacity:TREE,pointer:tree.as_ptr() as usize,head:7,length:8};
    for idx in 0..8 {user[8]=idx as u8; for flag in 0..=255u8 {tree[0xe8+2*idx]=flag;
        for reducing in [false,true] {check(&h,&user,reducing,oracle(flag,reducing));count+=1}
    }}
    for miss in [1u64,0x100000001] {user[..8].copy_from_slice(&miss.to_le_bytes());check(&h,&user,false,(0x19d,0xa5));}
    user[..8].copy_from_slice(&0x100000000u64.to_le_bytes());tree[0xe8+2*7]=0;check(&h,&user,false,(0x1a2,0));
    h.rows.pointer=0;check(&h,&user,false,(0x19d,0xa5));
    // Short circuits must not call either search helper or touch an invalid row pointer.
    for kind in [0,TREE] {for cap in [TREE+1,0] {if kind==0 && cap==0 {continue}
        h.kind=kind;h.rows=Rows{capacity:cap,pointer:0,head:usize::MAX,length:usize::MAX};
        let before=CALLS.load(Ordering::Relaxed);check(&h,&user,false,(0x1a2,1));assert_eq!(before,CALLS.load(Ordering::Relaxed));
    }}
    // Bounds rejection precedes pointer dereference, including usize::MAX.
    for idx in [0,1,usize::MAX] {let d=Houses{capacity:0,pointer:std::ptr::null(),length:0};
        assert!(std::panic::catch_unwind(||{let mut o=output();approval(&mut o,&[0;20],idx,&d,false);}).is_err());
    }
    println!("{count} value/ring-wrap cases plus boundary, guard and payload checks");
}}
