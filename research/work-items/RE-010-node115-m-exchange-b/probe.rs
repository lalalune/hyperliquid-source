// MIT. The replay fills the array expressions in the named modules.
#![no_std]
pub type Site = &'static core::panic::Location<'static>;
include!("modules.rs");
