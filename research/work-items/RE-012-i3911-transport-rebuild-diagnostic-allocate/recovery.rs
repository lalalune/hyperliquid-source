// MIT; independently authored from the observed #115 constructor ABI.
#[repr(C)]
pub struct Trace { pub words: [u64; 6] }
unsafe extern "C-unwind" { fn cleanup_trace(p: *mut u64); fn allocation_failed(align: usize, size: usize) -> !; }
unsafe extern "C" { fn allocate(size: usize) -> *mut Object; static DIAGNOSTIC_TABLE: u8; }
impl Drop for Trace {
 fn drop(&mut self) { if self.words[0] as u32 == 2 { unsafe { cleanup_trace(self.words.as_mut_ptr().add(1)); } } }
}
#[repr(C)]
pub struct Object { pub table: *const u8, pub trace: Trace }
#[unsafe(no_mangle)]
pub unsafe extern "C-unwind" fn diagnostic_allocate(trace: *const Trace) -> *mut Object {
 unsafe {
  let value = Object { table: &DIAGNOSTIC_TABLE, trace: trace.read() };
  let dest = allocate(56);
  if dest.is_null() { allocation_failed(8,56); }
  dest.write(value);
  dest
 }
}
#[cfg(test)]
mod tests {
 use super::*;
 use std::sync::Mutex;
 static EVENTS: Mutex<Vec<(usize,usize)>> = Mutex::new(Vec::new());
 static FAIL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
 #[unsafe(no_mangle)] static DIAGNOSTIC_TABLE: u8 = 0;
 #[unsafe(no_mangle)] unsafe extern "C" fn allocate(n:usize)->*mut Object {
  EVENTS.lock().unwrap().push((0,n));
  if FAIL.load(std::sync::atomic::Ordering::Relaxed) { std::ptr::null_mut() }
  else { unsafe {std::alloc::alloc(std::alloc::Layout::from_size_align(n,8).unwrap()).cast()} }
 }
 #[unsafe(no_mangle)] unsafe extern "C-unwind" fn allocation_failed(a:usize,n:usize)->! {
  EVENTS.lock().unwrap().push((a,n)); std::panic::panic_any(12345u64)
 }
 #[unsafe(no_mangle)] unsafe extern "C-unwind" fn cleanup_trace(p:*mut u64) {
  EVENTS.lock().unwrap().push((2,unsafe{p.read()} as usize));
 }
 #[test] fn allocation_and_failure_boundaries() {
  std::panic::set_hook(Box::new(|_|{}));
  let tags=[0,1,2,3,255,u32::MAX as u64,u64::MAX,0x100000002,0x200000000];
  let mut count=0;
  for tag in tags { for word in [0,1,1<<31,1<<32,1<<63,u64::MAX] { for fail in [false,true] {
   EVENTS.lock().unwrap().clear(); FAIL.store(fail,std::sync::atomic::Ordering::Relaxed);
   let trace=std::mem::ManuallyDrop::new(Trace{words:[tag,word,word^7,word.rotate_left(13),!word,word.wrapping_add(1)]});
   let result=std::panic::catch_unwind(||unsafe{diagnostic_allocate(&*trace)});
   let mut expected=vec![(0,56)];
   if fail {
    assert_eq!(*result.unwrap_err().downcast::<u64>().unwrap(),12345);
    expected.push((8,56)); if tag as u32==2 {expected.push((2,word as usize));}
   } else {
    let p=result.unwrap();unsafe {
     assert_eq!((*p).table,&DIAGNOSTIC_TABLE as *const u8);
     assert_eq!((*p).trace.words,trace.words);
     std::alloc::dealloc(p.cast(),std::alloc::Layout::from_size_align(56,8).unwrap());
    }
   }
   assert_eq!(*EVENTS.lock().unwrap(),expected);count+=1;
  }}}
  assert_eq!(std::mem::size_of::<Object>(),56);assert_eq!(count,108);
 }
}
