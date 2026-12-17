#![no_std]
use handles::{Cache, Env};
#[path = "../../../../src/node115-owned-db-open/resources.rs"]
mod resources;
type Record = resources::RetainedOptions<Env, Cache>;
pub static RELEASE: unsafe fn(*mut Record) = core::ptr::drop_in_place;
