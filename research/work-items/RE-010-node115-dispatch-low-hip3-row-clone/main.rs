//! Independent layout hypothesis for node #115 FDE 0x23224f0.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[repr(C)]
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub words: [u64; 4],
    pub index: u32,
    pub bytes: [u8; 16],
    pub flag: bool,
    pub tail: [u8; 2],
}
#[inline(never)]
pub fn row_clone(rows: &Vec<Row>) -> Vec<Row> { rows.clone() }
fn main() { std::hint::black_box(row_clone as *const ()); }
#[cfg(test)]
mod tests {
 use super::*;
 #[test] fn layout() {
  assert_eq!(size_of::<Row>(),56);
  assert_eq!(align_of::<Row>(),8);
  assert_eq!(std::mem::offset_of!(Row,index),32);
  assert_eq!(std::mem::offset_of!(Row,bytes),36);
  assert_eq!(std::mem::offset_of!(Row,flag),52);
  assert_eq!(std::mem::offset_of!(Row,tail),53);
 }
 #[test] fn clone_boundaries() {
  for n in [0,1,2,17] {
   let mut rows: Vec<_> = (0..n).map(|i| Row { words:[u64::MAX-i;4],index:i as u32,bytes:[i as u8;16],flag:true,tail:[0,255]}).collect();
   let copy=row_clone(&rows);
   assert_eq!(copy,rows); assert_eq!(copy.capacity(),n as usize);
   if n>0 {assert_ne!(copy.as_ptr(),rows.as_ptr()); rows[0].tail[0]=1;assert_eq!(copy[0].tail[0],0);}
  }
 }
}
