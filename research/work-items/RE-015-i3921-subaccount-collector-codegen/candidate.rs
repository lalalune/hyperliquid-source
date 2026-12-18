// Independently authored compiler probe. MIT. Unresolved helpers; no byte match.
#[repr(C)]
pub struct Input { name: String, sub: [u8;20], master: [u8;20] }
#[repr(C)]
pub struct Output { words: [u64;43] }
unsafe extern "Rust" { fn construct(row: &Input, state: usize, context: usize) -> Output; fn release(row: &mut Output); }
impl Drop for Output { fn drop(&mut self) { unsafe { release(self) } } }
#[cfg(not(slice_input))]
#[inline(never)]
pub fn collect_rows<I: Iterator<Item=Output>>(rows: I) -> Vec<Output> { rows.collect() }
#[cfg(not(slice_input))]
#[unsafe(no_mangle)]
pub fn entry(rows: &[Input], state: usize, context: usize) -> Vec<Output> {
 #[cfg(not(borrow_capture))]
 let mapped = rows.iter().map(move |r| unsafe { construct(r,state,context) });
 #[cfg(borrow_capture)]
 let mapped = rows.iter().map(|r| unsafe { construct(r,state,context) });
 collect_rows(mapped)
}

#[cfg(slice_input)]
#[unsafe(no_mangle)]
pub fn collect_rows(rows: &[Input], state: usize, context: usize) -> Vec<Output> {
 rows.iter().map(|r| unsafe { construct(r,state,context) }).collect()
}
#[cfg(slice_input)]
pub use collect_rows as entry;

#[cfg(test)]
mod tests {
 use super::*;
 use std::cell::RefCell;
 thread_local! { static TRACE: RefCell<Vec<(u8,usize,usize)>> = const { RefCell::new(Vec::new()) }; }
 #[unsafe(export_name="construct")]
 fn make(row: &Input, state: usize, context: usize) -> Output {
   TRACE.with(|t| t.borrow_mut().push((row.sub[0],state,context)));
   if row.sub[0]==255 { panic!("synthetic helper unwind"); }
   Output {words: [row.sub[0] as u64;43]}
 }
 #[unsafe(export_name="release")]
 fn free(row: &mut Output) { TRACE.with(|t| t.borrow_mut().push((254,row.words[0] as usize,0))); }
 fn row(id:u8)->Input { Input {name:String::from("fixture"),sub:[id;20],master:[0;20]} }
 #[test]
 fn layout() { assert_eq!(size_of::<Input>(),64); assert_eq!(size_of::<Output>(),344); assert_eq!(align_of::<Output>(),8); }
 #[test]
 fn ordered_owned_results() {
   for n in [0,1,2,20,21,64] {
     TRACE.with(|t| t.borrow_mut().clear());
     let input:Vec<_>=(0..n).map(row).collect();
     let output=entry(&input,17,29);
     assert_eq!(output.len(),n as usize);
     for (i,r) in output.iter().enumerate() {assert_eq!(r.words,[i as u64;43]);}
     assert_eq!(TRACE.with(|t|t.borrow().clone()),(0..n).map(|i|(i,17,29)).collect::<Vec<_>>());
     drop(output);
     assert_eq!(TRACE.with(|t|t.borrow().len()),2*n as usize);
   }
 }
 #[test]
 fn partial_construction_unwinds() {
   for n in [0,1,3,21] {
     TRACE.with(|t|t.borrow_mut().clear());
     let mut input:Vec<_>=(0..n).map(row).collect(); input.push(row(255));
     assert!(std::panic::catch_unwind(||entry(&input,17,29)).is_err());
     let trace=TRACE.with(|t|t.borrow().clone());
     assert_eq!(trace[..=n as usize],(0..n).chain([255]).map(|i|(i,17,29)).collect::<Vec<_>>());
     assert_eq!(trace[n as usize+1..],(0..n).map(|i|(254,i as usize,0)).collect::<Vec<_>>());
   }
 }
}
