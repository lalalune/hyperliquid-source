//! Lazy thread_local whose value's drop may unwind (dyn drop), so the DtorUnwindGuard rtabort!
//! landing pad (and <sys::stdio::Stderr as Write>::write_fmt) is instantiated in this crate.
#![forbid(unsafe_code)]
use std::any::Any;
use std::cell::RefCell;
thread_local! { static L: RefCell<Vec<Box<dyn Any>>> = RefCell::new(Vec::with_capacity(4)); }
pub fn push(x: Box<dyn Any>) -> usize { L.with(|v| { v.borrow_mut().push(x); v.borrow().len() }) }
