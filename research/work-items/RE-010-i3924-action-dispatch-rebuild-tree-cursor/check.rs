// SPDX-License-Identifier: MIT
extern crate probe;
extern crate core_probe;
use std::sync::atomic::{AtomicUsize,Ordering};
static INSERTS: AtomicUsize=AtomicUsize::new(0);
use std::ptr;
#[unsafe(no_mangle)] pub static BAD_TAG: u8 = 71;
#[unsafe(no_mangle)] pub static MISSING_PARENT: u8 = 72;
#[unsafe(no_mangle)] pub unsafe extern "C" fn tree_invariant_failed(p: *const u8) -> ! {
    let expected = if p == &raw const BAD_TAG {71} else if p == &raw const MISSING_PARENT {72} else {99};
    std::process::exit(expected)
}
struct Tree { nodes: Vec<Box<[usize;74]>>, rows: Vec<(*const u8,*const u8)> }
impl Tree {
    fn new() -> Self {Self{nodes:vec![],rows:vec![]}}
    fn build(&mut self, height:usize, keys:usize, parent:usize, edge:usize) -> usize {
        let mut allocation=Box::new([0usize;74]);
        let p=allocation.as_mut_ptr().cast::<u8>();
        self.nodes.push(allocation);
        unsafe {
            p.cast::<usize>().write(parent);
            p.add(0x1ec).cast::<u16>().write(edge as u16);
            p.add(0x1ee).cast::<u16>().write(keys as u16);
            for i in 0..=keys {
                if height>0 {
                    let child=self.build(height-1,keys,p as usize,i);
                    p.add(0x1f0+i*8).cast::<usize>().write(child);
                }
                if i<keys {
                    let key=p.add(0x110+20*i);let value=p.add(8+24*i);
                    let id=self.rows.len() as u64;
                    ptr::copy_nonoverlapping(id.to_le_bytes().as_ptr(),key,8);
                    value.cast::<usize>().write(id as usize);
                    self.rows.push((key,value));
                }
            }
        }
        p as usize
    }
}
fn traversal(height:usize,keys:usize,limit:Option<usize>) -> usize {
    let mut tree=Tree::new();let root=tree.build(height,keys,0,0);
    let snapshot:Vec<_>=tree.nodes.iter().map(|n|**n).collect();
    let n=limit.unwrap_or(tree.rows.len()).min(tree.rows.len());
    let mut iter=[1,0,root,height,0xfeed,0xdead,0xbeef,0xcafe,n];
    for (j,&(key,value)) in tree.rows.iter().take(n).enumerate() {
        let pair=unsafe {probe::next_tree(iter.as_mut_ptr())};
        assert_eq!(pair.key,key);assert_eq!(unsafe{pair.value.assume_init()},value);
        assert_eq!(unsafe{value.cast::<usize>().read()},j);
        assert_eq!(iter[2],0);assert_eq!(iter[8],n-j-1);
        assert_eq!(&iter[4..8],&[0xfeed,0xdead,0xbeef,0xcafe]);
    }
    let finished=iter;
    for _ in 0..3 {assert!(unsafe{probe::next_tree(iter.as_mut_ptr())}.key.is_null());assert_eq!(iter,finished);}
    for (node,before) in tree.nodes.iter().zip(snapshot) {assert_eq!(**node,before);}
    n
}
#[unsafe(no_mangle)] pub unsafe extern "C" fn compare_bytes(a:*const u8,b:*const u8,n:usize)->i32 {
    i32::from(unsafe{std::slice::from_raw_parts(a,n)!=std::slice::from_raw_parts(b,n)})
}
#[unsafe(no_mangle)] pub unsafe extern "C" fn insert_name(out:*mut core_probe::Owned,_map:*mut usize,_key:*const u8,_name:*const core_probe::Owned) {
    INSERTS.fetch_add(1,Ordering::SeqCst);
    unsafe{ptr::addr_of_mut!((*out).capacity).write(core_probe::NONE);}
}
#[unsafe(no_mangle)] pub extern "C" fn remove_name(_: *mut core_probe::Owned,_:*mut usize,_:*const u8) {panic!("unexpected remove")}
#[unsafe(no_mangle)] pub extern "C" fn release_bytes(_: *mut u8,_:usize,_:usize) {panic!("unexpected release")}
fn core_scan() {
    let mut tree=Tree::new();let root=tree.build(1,1,0,0);
    let names=[b"one",b"TWO",b"tri"];
    for ((_,v),name) in tree.rows.iter().zip(names) {unsafe {
        (*v as *mut core_probe::Owned).write(core_probe::Owned{capacity:0,data:name.as_ptr() as *mut u8,len:3});
    }}
    let mut state=vec![0usize;0x3fa8/8];
    state[0x3f88/8..0x3fa8/8].copy_from_slice(&[core_probe::NONE,root,1,3]);
    let key=[42u8;20];
    for (name,status,inserts) in [(b"TWO".as_slice(),0xe4,0),(b"two".as_slice(),0x1a2,1),(b"fives".as_slice(),0x1a2,2)] {
        let input=core_probe::Owned{capacity:0,data:name.as_ptr() as *mut u8,len:name.len()};
        let mut out=[0xaaaa_u16;56];
        unsafe{core_probe::display_core(out.as_mut_ptr(),state.as_mut_ptr().cast(),key.as_ptr(),&input);}
        assert_eq!(out[0],status);assert!(out[1..].iter().all(|v|*v==0xaaaa));
        assert_eq!(INSERTS.load(Ordering::SeqCst),inserts);
    }
}
fn main() {
    let mode=std::env::args().nth(1).unwrap_or_default();
    if mode=="bad-tag" {
        let mut iter=[2,0,0,0,0,0,0,0,1];unsafe{probe::next_tree(iter.as_mut_ptr());}panic!("accepted bad tag");
    }
    if mode=="missing-parent" {
        let mut tree=Tree::new();let root=tree.build(0,0,0,0);
        let mut iter=[1,root,0,0,0,0,0,0,1];unsafe{probe::next_tree(iter.as_mut_ptr());}panic!("accepted missing parent");
    }
    let mut rows=0;let mut cases=0;
    for keys in 0..=11 {rows+=traversal(0,keys,None);cases+=1;}
    for height in 1..=4 {for keys in 1..=3 {for limit in [None,Some(0),Some(1),Some(5)] {rows+=traversal(height,keys,limit);cases+=1;}}}
    for height in [7,8,9] {rows+=traversal(height,1,None);cases+=1;}
    // Empty count must avoid tag and node reads, and leave all cursor fields untouched.
    let mut empty=[usize::MAX;9];empty[8]=0;let saved=empty;
    assert!(unsafe{probe::next_tree(empty.as_mut_ptr())}.key.is_null());assert_eq!(saved,empty);
    // Tag is a dword, not a qword; a resumed cursor never rewrites it.
    let mut tree=Tree::new();let root=tree.build(0,2,0,0);
    let mut iter=[0xabcdef0000000001,root,0,1,1,2,3,4,1];
    let pair=unsafe{probe::next_tree(iter.as_mut_ptr())};assert_eq!(pair.key,tree.rows[1].0);assert_eq!(iter[0],0xabcdef0000000001);
    core_scan();
    println!("PASS: {cases} complete/prefix traversal cases; {rows} ordered pairs; empty-count and dword-tag controls; 3 recovered-core scan fixtures");
}
