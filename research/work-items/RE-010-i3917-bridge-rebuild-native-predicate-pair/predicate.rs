// Independently authored from #115 static observations. MIT.
// Borrowed descriptor projection; does not own or destroy native tokens.
// SAFETY: for tags 7/9, children must name len initialized 40-byte Token
// records for the entire call, recursively, with valid Rust slice bounds.
// Every record must be aligned and initialized. Trees must be finite.
// Other tags never dereference payload fields. No native allocator claim.
#[repr(C)]
pub struct Token { pub tag: u8, pub pad: [u8;7], pub capacity: usize, pub children: *const Token, pub len: usize, pub last: usize }
#[inline(never)]
unsafe fn a(t: &Token) -> bool {
 match t.tag {
  2|6|8 => true,
  7 => std::slice::from_raw_parts(t.children,t.len).iter().any(|c| b(c)),
  9 => std::slice::from_raw_parts(t.children,t.len).iter().any(|c| a(c)),
  _=>false,
 }
}
#[inline(never)]
unsafe fn b(t: &Token) -> bool {
 match t.tag {
  2|6|8 => true,
  7 => std::slice::from_raw_parts(t.children,t.len).iter().any(|c| b(c)),
  9 => std::slice::from_raw_parts(t.children,t.len).iter().any(|c| a(c)),
  _=>false,
 }
}

#[no_mangle]
pub unsafe fn classify(t: &Token) -> bool { a(t) }
