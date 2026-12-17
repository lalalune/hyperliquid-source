#![allow(dead_code)]
#[derive(Clone,Debug,PartialEq,Eq)]
#[repr(C)]
pub struct Row {pub bound:u64, pub payload:[u64;4]}
#[no_mangle]
pub fn compact(rows:&mut Vec<Row>) {
 rows.dedup_by(|later,earlier| {
  if later.bound == earlier.bound {
   std::mem::swap(&mut later.payload, &mut earlier.payload);
   true
  } else {false}
 });
}
