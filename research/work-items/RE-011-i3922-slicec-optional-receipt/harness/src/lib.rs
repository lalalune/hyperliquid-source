//! Independently authored Node #115 receipt adapter projection. MIT.
//! Opaque 80-byte logs model stride only; their fields and destructor are excluded.
#[repr(C)] #[derive(Clone, Debug, PartialEq)] pub struct Log([u8;80]);
#[repr(C)] pub struct Receipt { pub logs: Vec<Log>, pub cumulative: u64, pub flags: u16 }
#[cfg(not(test))]
extern "Rust" { fn clone_logs(out: *mut Vec<Log>, logs: *const Vec<Log>); }
/// # Safety
/// The external clone_logs must initialize a valid Vec<Log> on normal return
/// and clean partial allocations on unwind. Input remains borrowed.
#[no_mangle]
pub unsafe fn clone_optional_receipt(input: Option<&Receipt>) -> Option<Receipt> {
 input.map(|v| {
 let flags=v.flags; let cumulative=v.cumulative;
 let mut row=std::mem::MaybeUninit::<Receipt>::uninit(); let p=row.as_mut_ptr();
 clone_logs(std::ptr::addr_of_mut!((*p).logs), &v.logs);
 std::ptr::addr_of_mut!((*p).flags).write(flags);
 std::ptr::addr_of_mut!((*p).cumulative).write(cumulative);
 row.assume_init()
 })
}

#[cfg(test)]
std::thread_local! { static CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) }; }
// Observer/model only. This is absent from the compared production object.
#[cfg(test)]
unsafe fn clone_logs(out: *mut Vec<Log>, input: *const Vec<Log>) {
 CALLS.with(|c| c.set(c.get()+1));
 out.write((*input).clone());
}
#[cfg(test)] mod tests {
 use super::*;
 #[test] fn absent_does_not_clone() {
  CALLS.with(|c| c.set(0));
  assert!(unsafe { clone_optional_receipt(None) }.is_none());
  CALLS.with(|c| assert_eq!(c.get(),0));
 }
 #[test] fn populated_preserves_scalars_and_owns_logs() {
  assert_eq!(std::mem::size_of::<Receipt>(),40);
  assert_eq!(std::mem::offset_of!(Receipt,cumulative),24);
  assert_eq!(std::mem::offset_of!(Receipt,flags),32);
  for n in [0,1,3] { for cumulative in [0,1,u64::MAX] { for flags in [0,1,255,256,u16::MAX] {
   let input=Receipt{logs:(0..n).map(|i|Log([i as u8;80])).collect(),cumulative,flags};
   CALLS.with(|c| c.set(0));
   let mut got=unsafe {clone_optional_receipt(Some(&input))}.unwrap();
   CALLS.with(|c| assert_eq!(c.get(),1));
   assert_eq!((got.cumulative,got.flags),(cumulative,flags));
   assert_eq!(got.logs,input.logs);
   if n>0 {assert_ne!(got.logs.as_ptr(),input.logs.as_ptr()); got.logs[0].0[0]=255; assert_eq!(input.logs[0].0[0],0);}
  }}}
 }
}
