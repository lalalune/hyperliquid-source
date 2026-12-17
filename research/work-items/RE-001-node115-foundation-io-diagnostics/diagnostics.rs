#![forbid(unsafe_code)]

use std::fmt::Display;
use std::io::Error;
use std::process::Child;

pub fn liner(name: &&String, error: Error) -> ! {
    panic!("{}: {}", *name, error)
}

pub fn child(handle: &&Child, error: Error) -> ! {
    panic!("{:?}: {}", *handle, error)
}

pub fn launch(name: &&String, arguments: &&Vec<String>, error: Error) -> ! {
    panic!("{}, {:?}: {}", *name, *arguments, error)
}

// The vtable also references Error's destructor, retaining its pointer ABI.
pub fn erased_error(error: Error) -> Box<dyn Display> {
    Box::new(error)
}
