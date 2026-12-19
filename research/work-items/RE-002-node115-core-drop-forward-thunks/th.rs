use std::any::Any;
pub struct Inner { pub a: String, pub b: Vec<String>, pub c: Box<dyn Any> }
pub struct Wrapper(pub Inner, pub u64);
pub fn wrapped(i: Inner) -> Box<dyn Any> { Box::new(Wrapper(i, 3)) }
pub fn plain(i: Inner) -> Box<dyn Any> { Box::new(i) }
