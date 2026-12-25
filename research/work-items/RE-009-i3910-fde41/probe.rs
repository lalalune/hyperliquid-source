// MIT. Compile only. Distinct error conversions keep the three trait implementations live.
#![allow(dead_code)]
use std::any::TypeId;
use std::fmt::{self, Debug, Display};
use std::fs::File;
use std::num::TryFromIntError;
use std::ptr::drop_in_place;
use std::sync::Arc;

#[repr(C)]
pub struct Options {
    prefix: [u32; 3],
    a: Option<File>,
    b: Option<File>,
    c: Option<File>,
    d: Option<File>,
}
#[used]
pub static FILES: unsafe fn(*mut Options) = drop_in_place::<Options>;
#[cfg(not(shared))]
#[used]
pub static RELEASE: unsafe fn(*mut Vec<(u8, Arc<File>)>) = drop_in_place::<Vec<(u8, Arc<File>)>>;

#[cfg(shared)]
#[used]
pub static SHARED: unsafe fn(*mut Vec<(u8, Arc<directory::Directory>)>) =
    drop_in_place::<Vec<(u8, Arc<directory::Directory>)>>;

#[used]
pub static TAGS: [TypeId; 3] = [TypeId::of::<shlex::QuoteError>(), TypeId::of::<TryFromIntError>(), TypeId::of::<fmt::Error>()];
#[used]
pub static SHELL: fn(shlex::QuoteError) -> anyhow::Error = anyhow::Error::new;
#[used]
pub static INTEGER: fn(TryFromIntError) -> anyhow::Error = anyhow::Error::new;
#[used]
pub static FORMAT: fn(fmt::Error) -> anyhow::Error = anyhow::Error::new;
#[used]
pub static MSG: fn(fmt::Arguments<'_>) -> anyhow::Error = anyhow::__private::format_err;

pub fn list(v: &Vec<&String>, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}
pub fn display(v: &String, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Display::fmt(v, f)
}
pub fn debug(v: &String, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}
pub fn error(v: &fmt::Error, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    Debug::fmt(v, f)
}

#[cfg(tikv)]
#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    #[cfg(shared)]
    std::hint::black_box(directory::release as *const ());
    std::hint::black_box((list as *const (), display as *const (), debug as *const (), error as *const ()));
}
