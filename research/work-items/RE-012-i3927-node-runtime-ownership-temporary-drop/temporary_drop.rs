// Independently authored, MIT. Valid initialized 64-byte temporary only.
#![allow(non_snake_case)]
#[cfg(not(test))]
unsafe extern "Rust" {

 fn drop_io(p: *mut u8);
 fn drop_frames(p: *mut u8);
 static DEALLOC: unsafe extern "C" fn(*mut u8, usize, usize);
 static DIAGNOSTIC: unsafe fn(*const u8, usize, *const u8) -> !;
 static MESSAGE: u8;
 static LOCATION: u8;
}
struct IoGuard(*mut u8);
impl Drop for IoGuard { fn drop(&mut self) { unsafe { drop_io(self.0.add(56)) } } }
#[unsafe(no_mangle)]
pub unsafe fn cleanup_temporary(p: *mut u8) {
 unsafe {
 if p.add(8).cast::<u32>().read() == 2 {
  match p.add(48).cast::<u32>().read() {
   0 | 3 => { drop_frames(p.add(16));
    let cap=p.add(16).cast::<usize>().read();
    if cap != 0 { DEALLOC(p.add(24).cast::<*mut u8>().read(),cap.wrapping_mul(56),0); }
   },
   2 => {},
   _ => { let _io = IoGuard(p); DIAGNOSTIC(&MESSAGE,121,&LOCATION) },
  }
 }
 drop_io(p.add(56));
 }
}

#[cfg(test)]
mod checks {
 use super::*;
 use std::cell::RefCell;
 thread_local! { static LOG: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
 static BASE: RefCell<usize> = const { RefCell::new(0) };
 static THROW_FRAMES: RefCell<bool> = const { RefCell::new(false) };
 static THROW_IO: RefCell<bool> = const { RefCell::new(false) };
 static REPLACE_CAP: RefCell<Option<usize>> = const { RefCell::new(None) }; }
 fn event(s:String) { LOG.with(|l|l.borrow_mut().push(s)); }
 pub unsafe fn drop_frames(p:*mut u8) {
  BASE.with(|b|assert_eq!(p as usize,*b.borrow()+16)); event("frames@16".into());
  if THROW_FRAMES.with(|v|*v.borrow()) { panic!("mock frames unwind") }
  REPLACE_CAP.with(|v|if let Some(cap)=*v.borrow(){unsafe{p.cast::<usize>().write(cap)}});
 }
 pub unsafe fn drop_io(p:*mut u8) {
  BASE.with(|b|assert_eq!(p as usize,*b.borrow()+56)); event("io@56".into());
  if THROW_IO.with(|v|*v.borrow()) { panic!("mock io unwind") }
 }
 unsafe extern "C" fn dealloc(p:*mut u8,n:usize,a:usize) {
  assert_eq!(p as usize,0x1230); assert_eq!(a,0); event(format!("free:{n}"));
 }
 unsafe fn diagnostic(p:*const u8,n:usize,l:*const u8)->! {
  assert_eq!(p,&MESSAGE as *const u8);assert_eq!(l,&LOCATION as *const u8);assert_eq!(n,121);
  event("diagnostic".into());panic!("mock diagnostic unwind")
 }
 pub static MESSAGE:u8=0;
 pub static LOCATION:u8=0;
 pub static DEALLOC:unsafe extern "C" fn(*mut u8,usize,usize)=dealloc;
 pub static DIAGNOSTIC:unsafe fn(*const u8,usize,*const u8)-> ! =diagnostic;
 #[test]
 fn double_unwind() {
  if std::env::var_os("TEMP_DROP_DOUBLE").is_none() {return}
  let mut storage=[0u64;8];let p=storage.as_mut_ptr().cast::<u8>();
  unsafe{p.add(8).cast::<u32>().write(2);p.add(48).cast::<u32>().write(1);}
  BASE.with(|b|*b.borrow_mut()=p as usize);THROW_IO.with(|v|*v.borrow_mut()=true);
  unsafe{cleanup_temporary(p)};
 }
 #[test]
 fn target_derived_cases() {
  let path=std::env::var("TEMP_DROP_CASES").unwrap();
  let cases=std::fs::read_to_string(path).unwrap();
  let mut count=0;
  for row in cases.lines() {
   let x:Vec<_>=row.split('|').collect();
   let outer:u32=x[0].parse().unwrap(); let inner:u32=x[1].parse().unwrap();
   let cap:usize=x[2].parse().unwrap(); let throws=x[3]=="1";
   THROW_FRAMES.with(|v|*v.borrow_mut()=x[3]=="2");
   let replacement=if x[4]=="-"{None}else{Some(x[4].parse().unwrap())};
   let mut storage=[0u64;8];let p=storage.as_mut_ptr().cast::<u8>();
   unsafe {p.add(8).cast::<u32>().write(outer);p.add(48).cast::<u32>().write(inner);
    p.add(16).cast::<usize>().write(cap);p.add(24).cast::<usize>().write(0x1230);}
   BASE.with(|b|*b.borrow_mut()=p as usize);LOG.with(|l|l.borrow_mut().clear());
   THROW_IO.with(|v|*v.borrow_mut()=throws);REPLACE_CAP.with(|v|*v.borrow_mut()=replacement);
   let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||unsafe{cleanup_temporary(p)}));
   assert_eq!(result.is_err(),x[5]=="1","{row}");
   assert_eq!(LOG.with(|l|l.borrow().join(",")),x[6],"{row}");count+=1;
  }
  println!("validated {count} target-derived traces");
 }
}
#[cfg(test)] use checks::{drop_frames,drop_io,DEALLOC,DIAGNOSTIC,MESSAGE,LOCATION};
