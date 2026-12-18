// Independently authored MIT layout candidate for the retirement collector.
use std::collections::{btree_map, vec_deque};
pub type Address = [u8;20];
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Retired { pub stamp: u64, pub owner: Address }
pub enum Iter<'a> { Small(vec_deque::Iter<'a,(Address,Retired)>), Large(btree_map::Iter<'a,Address,Retired>) }
impl<'a> Iterator for Iter<'a> {
 type Item=(&'a Address,&'a Retired);
 #[inline]
 fn next(&mut self)->Option<Self::Item>{match self {Self::Small(r)=>r.next().map(|(k,v)|(k,v)), Self::Large(r)=>tree_step(r)}}
 #[inline]
 fn size_hint(&self)->(usize,Option<usize>){match self {Self::Small(r)=>r.size_hint(),Self::Large(r)=>r.size_hint()}}
}
#[unsafe(no_mangle)]
pub fn expired(rows: Iter<'_>, epoch: &u64)->Vec<Address>{
 rows.filter_map(|(signer,value)| if *epoch > value.stamp {Some(*signer)} else {None}).collect()
}
#[cfg(not(test))]
mod allocator {
 use std::alloc::{GlobalAlloc,Layout};
 unsafe extern "C" {fn _rjem_malloc(n:usize)->*mut u8;fn _rjem_mallocx(n:usize,flags:i32)->*mut u8;fn _rjem_sdallocx(p:*mut u8,n:usize,flags:i32);}
 struct Alloc;
 fn flags(l:Layout)->i32{if l.align()<=16 && l.align()<=l.size(){0}else{l.align().trailing_zeros() as i32}}
 unsafe impl GlobalAlloc for Alloc {
  #[inline] unsafe fn alloc(&self,l:Layout)->*mut u8{let f=flags(l);unsafe{if f==0{_rjem_malloc(l.size())}else{_rjem_mallocx(l.size(),f)}}}
  #[inline] unsafe fn dealloc(&self,p:*mut u8,l:Layout){unsafe{_rjem_sdallocx(p,l.size(),flags(l))}}
 }
 #[global_allocator] static A:Alloc=Alloc;
}

#[inline(never)]
fn tree_step<'a>(r:&mut btree_map::Iter<'a,Address,Retired>)->Option<(&'a Address,&'a Retired)>{r.next()}
