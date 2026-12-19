use bytes::Bytes;
use std::any::Any;
#[repr(C)]
pub struct Root { pub pre: [u64; 5], pub value: Option<Bytes>, pub post: [u64; 15] }
pub fn boxed(pre: [u64; 5], value: Option<Bytes>) -> Box<dyn Any> { Box::new(Root { pre, value, post: [0; 15] }) }
