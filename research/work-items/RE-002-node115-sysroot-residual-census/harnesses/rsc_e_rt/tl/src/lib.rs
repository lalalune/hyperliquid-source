//! A crate whose only std-io contact is a lazily initialised thread_local with a destructor
//! (the shape of crossbeam-epoch's HANDLE), so its CGU holds the DtorUnwindGuard rtabort path.
#![forbid(unsafe_code)]
use std::cell::RefCell;
thread_local! { static L: RefCell<Vec<String>> = RefCell::new(Vec::with_capacity(4)); }
pub fn push(s: String) -> usize { L.with(|v| { v.borrow_mut().push(s); v.borrow().len() }) }
