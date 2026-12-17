// Independently authored MIT. Symbolic data and complete gated callbacks.
#![allow(non_upper_case_globals)]
use std::ptr::{null, addr_of, read_volatile};
#[repr(C)]
pub struct Node { tag: u64, name: *const u8, count: usize, children: *const Node, handler: Option<unsafe extern "C" fn()> }
unsafe impl Sync for Node {}
impl Node {
 const fn leaf(name: *const u8, h: unsafe extern "C" fn()) -> Self { Self {tag:1,name,count:0,children:null(),handler:Some(h)} }
 const fn branch(name: *const u8, children: &'static [Node]) -> Self { Self {tag:1,name,count:children.len(),children:children.as_ptr(),handler:None} }
}
type Callback = unsafe extern "C" fn(*mut u8,*const usize,usize,usize)->*const Node;
#[repr(C)]
pub struct Descriptor { tag:u64, callback:Callback }
#[cfg(not(driver))]
extern "C" {
 static gate_a:u8; static gate_b:u8;
 static empty:u8; static live:u8; static accum:u8;
 fn h_6377530(); fn h_6377020(); fn h_63772b0(); fn h_6376da0();
}
#[no_mangle] pub static bins_leaves:[Node;2]=[
 Node::leaf(addr_of!(live),h_6377530), Node::leaf(addr_of!(accum),h_6377020)];
#[no_mangle] pub static lextents_leaves:[Node;2]=[
 Node::leaf(addr_of!(live),h_63772b0), Node::leaf(addr_of!(accum),h_6376da0)];
#[no_mangle] pub static bins_root:Node=Node::branch(addr_of!(empty),&bins_leaves);
#[no_mangle] pub static lextents_root:Node=Node::branch(addr_of!(empty),&lextents_leaves);
#[no_mangle] pub static bins_descriptor:Descriptor=Descriptor{tag:0,callback:bins_callback};
#[no_mangle] pub static lextents_descriptor:Descriptor=Descriptor{tag:0,callback:lextents_callback};
#[no_mangle]
pub unsafe extern "C" fn bins_callback(_: *mut u8,_:*const usize,_:usize,index:usize)->*const Node {
 if read_volatile(addr_of!(gate_a)) == 0 { return null(); }
 if read_volatile(addr_of!(gate_b)) != 1 { return null(); }
 if index > 35 { return null(); }
 addr_of!(bins_root)
}
#[no_mangle]
pub unsafe extern "C" fn lextents_callback(_: *mut u8,_:*const usize,_:usize,index:usize)->*const Node {
 if read_volatile(addr_of!(gate_a)) == 0 { return null(); }
 if read_volatile(addr_of!(gate_b)) != 1 { return null(); }
 if index > 195 { return null(); }
 addr_of!(lextents_root)
}
// Synthetic fixture definitions. Only the independently compiled driver runs.
#[cfg(driver)] #[no_mangle] static mut gate_a:u8=0;
#[cfg(driver)] #[no_mangle] static mut gate_b:u8=0;
#[cfg(driver)] #[no_mangle] static empty:u8=0;
#[cfg(driver)] #[no_mangle] static live:u8=0;
#[cfg(driver)] #[no_mangle] static accum:u8=0;
#[cfg(driver)] #[no_mangle] unsafe extern "C" fn h_6377530(){panic!("opaque leaf invoked")}
#[cfg(driver)] #[no_mangle] unsafe extern "C" fn h_6377020(){panic!("opaque leaf invoked")}
#[cfg(driver)] #[no_mangle] unsafe extern "C" fn h_63772b0(){panic!("opaque leaf invoked")}
#[cfg(driver)] #[no_mangle] unsafe extern "C" fn h_6376da0(){panic!("opaque leaf invoked")}
#[cfg(driver)] fn main(){
 use std::io::{self,BufRead,Write}; let mut out=io::BufWriter::new(io::stdout().lock());
 for line in io::stdin().lock().lines(){
  let line=line.unwrap();let v:Vec<usize>=line.split_whitespace().map(|s|s.parse().unwrap()).collect();assert_eq!(v.len(),3);
  unsafe {
   gate_a=u8::try_from(v[0]).unwrap();gate_b=u8::try_from(v[1]).unwrap();
   let a=(bins_descriptor.callback)(std::ptr::null_mut(),null(),0,v[2]);
   let b=(lextents_descriptor.callback)(std::ptr::null_mut(),null(),0,v[2]);
   assert!(a.is_null() || a==addr_of!(bins_root));assert!(b.is_null() || b==addr_of!(lextents_root));
   writeln!(out,"{} {}",(!a.is_null()) as u8,(!b.is_null()) as u8).unwrap();
  }
 }
}
