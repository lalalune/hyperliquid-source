// SPDX-License-Identifier: MIT
// Independently authored from the observed SysV register and table contract.
#![allow(clippy::missing_safety_doc)]
pub type Visit = unsafe extern "C" fn(usize, usize, usize, *const u8);
#[repr(C)]
pub struct VisitorTable { pub earlier: [usize;12], pub debug: Visit }
pub type Format = unsafe extern "C" fn(usize,usize)->u8;
#[repr(C)] pub struct DebugTable { pub drop:usize, pub size:usize, pub align:usize, pub format:Format }
#[cfg(not(test))]
extern "C" { fn format_nibbles(v:usize,f:usize)->u8; fn format_nested(v:usize,f:usize)->u8; }
#[cfg(test)] unsafe extern "C" fn format_nibbles(_:usize,_:usize)->u8 { 1 }
#[cfg(test)] unsafe extern "C" fn format_nested(_:usize,_:usize)->u8 { 2 }
static DEBUG_NIBBLES: DebugTable = DebugTable {drop:0,size:8,align:8,format:format_nibbles};
static DEBUG_NESTED: DebugTable = DebugTable {drop:0,size:8,align:8,format:format_nested};
macro_rules! thunk {
 ($name:ident,$table:ident) => {
  #[no_mangle]
  pub unsafe extern "C" fn $name(value: usize, field: usize, visitor: usize, table: *const VisitorTable) {
   ((*table).debug)(visitor, field, value, core::ptr::addr_of!($table).cast());
  }
 }
}
thunk!(record_nibbles_debug,DEBUG_NIBBLES);
thunk!(record_nested_debug,DEBUG_NESTED);
#[cfg(test)] mod tests {
 use super::*;
 #[repr(C)] struct Capture { field:usize, value:usize, descriptor:*const u8, calls:usize }
 unsafe extern "C" fn capture(v:usize,f:usize,x:usize,d:*const u8) {
  let c=&mut *(v as *mut Capture);c.field=f;c.value=x;c.descriptor=d;c.calls+=1;
 }
 #[test] fn all_registers_and_descriptor_bindings() {
  assert_eq!(core::mem::offset_of!(VisitorTable,debug),0x60);
  let table=VisitorTable{earlier:[usize::MAX;12],debug:capture};
  let cases:[(unsafe extern "C" fn(usize,usize,usize,*const VisitorTable),*const u8);2]=[
   (record_nibbles_debug,core::ptr::addr_of!(DEBUG_NIBBLES).cast()),
   (record_nested_debug,core::ptr::addr_of!(DEBUG_NESTED).cast()),
  ];
  let values=[0,1,7,8,15,16,0x7fff_ffff,0x8000_0000,usize::MAX/2,usize::MAX];
  for (thunk,descriptor) in cases { for x in values { for f in values {
   let mut c=Capture{field:!f,value:!x,descriptor:core::ptr::null(),calls:0};
   unsafe {thunk(x,f,&mut c as *mut Capture as usize,&table)};
   assert_eq!((c.field,c.value,c.descriptor,c.calls),(f,x,descriptor,1));
  }}}
 }
}
