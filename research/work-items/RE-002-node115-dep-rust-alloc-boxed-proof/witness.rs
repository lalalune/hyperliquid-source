#![no_std]
extern crate alloc;

use alloc::{boxed::Box, string::String};
use core::error::Error;

#[no_mangle]
pub fn boxed_string(message: String) -> Box<dyn Error + Send + Sync> {
    message.into()
}
