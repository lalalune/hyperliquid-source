extern crate jem_shim;
#[global_allocator]
static ALLOC: jem_shim::JemShim = jem_shim::JemShim;
// Independently authored compiler probe; MIT. Never execute this binary.
use std::ffi::{c_void,c_char,CStr};
pub struct Pinned { ptr:*mut c_void }
impl Drop for Pinned {fn drop(&mut self){unsafe{destroy_pin(self.ptr)}}}
unsafe extern "C" {
 fn destroy_pin(p:*mut c_void);
 fn read_options_create() -> *mut c_void;
 fn read_options_destroy(p:*mut c_void);
 fn get_pinned(db:*mut c_void,opts:*mut c_void,key:*const u8,len:usize,error:*mut *mut c_char)->*mut c_void;
 fn free_error(p:*mut c_char);
}
struct ReadOptions { first: Option<Vec<u8>>, second:Option<Vec<u8>>, ptr:*mut c_void }
impl Drop for ReadOptions {fn drop(&mut self){unsafe{read_options_destroy(self.ptr)}}}
#[inline(never)]
pub unsafe fn pinned_read(db:*mut c_void,key:Vec<u8>)->Result<Option<Pinned>,String>{
 let opts=ReadOptions{first:None,second:None,ptr:unsafe{read_options_create()}};
 get_with_options(db,key,&opts)
}
#[inline(always)]
unsafe fn get_with_options(db:*mut c_void,key:Vec<u8>,opts:&ReadOptions)->Result<Option<Pinned>,String>{
 let result=if opts.ptr.is_null(){Err("Unable to create RocksDB read options. This is a fairly trivial call, and its failure may be indicative of a mis-compiled or mis-loaded RocksDB library.".to_owned())}else{
  let mut error=std::ptr::null_mut();
  let pin=unsafe{get_pinned(db,opts.ptr,key.as_ptr(),key.len(),&mut error)};
  if error.is_null(){Ok(if pin.is_null(){None}else{Some(Pinned{ptr:pin})})}else{
   let msg=unsafe{CStr::from_ptr(error)}.to_string_lossy().into_owned();
   unsafe{free_error(error)}; Err(msg)
  }
 };
 drop(key);result
}
fn main(){ unsafe {std::hint::black_box(pinned_read(std::hint::black_box(std::ptr::null_mut()),std::hint::black_box(Vec::new()))).ok();} }
