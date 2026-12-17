#[cfg(test)] mod tests {
 use super::*;
 #[test] fn all_tags_owned_buffers() {
  let oracle=std::fs::read_to_string(std::env::var("KIND_ORACLE").unwrap()).unwrap();
  assert_eq!(oracle.lines().count(),11);
  for (tag,line) in oracle.lines().enumerate() {
   // Only the 11 table-proved valid discriminants are instantiated.
   let kind=unsafe {std::mem::transmute::<u64,Kind>(tag as u64)};
   let mut a=kind_name(kind); let b=kind_name(kind);
   assert_eq!(a,line); assert_eq!(b,line);
   assert_eq!(a.capacity(),line.len()); assert_eq!(b.capacity(),line.len());
   assert_ne!(a.as_ptr(),b.as_ptr());
   a.replace_range(0..1,"!"); assert_eq!(b,line);
   drop(a); assert_eq!(b,line); drop(b);
  }
 }
}
