use std::any::Any;
pub struct Inner { pub a: String, pub b: Vec<String>, pub c: Box<dyn Any> }
#[repr(C)]
pub struct At8 { pub tag: u64, pub inner: Inner }
#[repr(C)]
pub struct At16 { pub tag: u64, pub len: u64, pub inner: Inner }
pub fn at8(i: Inner) -> Box<dyn Any> { Box::new(At8 { tag: 1, inner: i }) }
pub fn at16(i: Inner) -> Box<dyn Any> { Box::new(At16 { tag: 1, len: 2, inner: i }) }
pub fn plain(i: Inner) -> Box<dyn Any> { Box::new(i) }
