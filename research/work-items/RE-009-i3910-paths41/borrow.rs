// MIT. Retain unwind paths and references to the caller's existing stack slot.
#![forbid(unsafe_code)]
use std::{fmt, hint::black_box, io};

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[inline(never)]
fn diagnostic(args: fmt::Arguments<'_>) -> usize {
    black_box(args);
    let code = black_box(1);
    assert_ne!(code, 0);
    code
}

#[inline(never)]
fn spawn(command: &&String, error: io::Error) -> usize {
    diagnostic(format_args!("spawn error {}: {error}", *command))
}

#[inline(never)]
fn wait(command: &&String, error: io::Error) -> usize {
    diagnostic(format_args!("wait error {}: {error}", *command))
}

#[inline(never)]
fn plain(command: &String, error: io::Error) -> usize {
    diagnostic(format_args!("spawn error {}: {error}", *command))
}

fn main() {
    black_box(std::ptr::drop_in_place::<io::Error> as *const ());
    black_box(spawn as fn(&&String, io::Error) -> usize);
    black_box(wait as fn(&&String, io::Error) -> usize);
    black_box(plain as fn(&String, io::Error) -> usize);
    black_box(<String as fmt::Display>::fmt as *const ());
    black_box(<&String as fmt::Display>::fmt as *const ());
}
