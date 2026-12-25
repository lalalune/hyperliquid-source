// MIT. Build-only distinctions between owners at the same ABI.
#![forbid(unsafe_code)]
use std::{fmt, hint::black_box, io};

#[global_allocator]
static ALLOCATOR: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[repr(C)]
pub struct Row([u64; 124]);

impl Drop for Row {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self).0[0] == 7 {
            panic!("test release")
        }
    }
}

type Pair = (u64, Row);

#[inline(never)]
fn dispatch<I: Iterator<Item = Row>>(iter: I) -> Vec<Row> {
    Vec::from_iter(iter)
}

#[inline(never)]
fn project(pairs: Vec<Pair>) -> Vec<Row> {
    dispatch(pairs.into_iter().map(|(_, row)| row))
}

#[inline(never)]
fn diagnostic(args: fmt::Arguments<'_>) -> usize {
    black_box(args);
    black_box(1)
}

#[inline(never)]
fn spawn(command: &&String, error: io::Error) -> usize {
    diagnostic(format_args!("spawn error {command}: {error}"))
}

#[inline(never)]
fn wait(command: &&String, error: io::Error) -> usize {
    diagnostic(format_args!("wait error {command}: {error}"))
}

#[inline(never)]
fn plain(command: &String, error: io::Error) -> usize {
    diagnostic(format_args!("spawn error {command}: {error}"))
}

fn main() {
    assert_eq!(std::mem::size_of::<Row>(), 992);
    assert_eq!(std::mem::size_of::<Pair>(), 1000);
    assert_eq!(std::mem::offset_of!(Pair, 1), 8);
    black_box(project as fn(Vec<Pair>) -> Vec<Row>);
    black_box(std::ptr::drop_in_place::<Vec<Pair>> as *const ());
    black_box(std::ptr::drop_in_place::<Vec<Row>> as *const ());
    black_box(spawn as fn(&&String, io::Error) -> usize);
    black_box(wait as fn(&&String, io::Error) -> usize);
    black_box(plain as fn(&String, io::Error) -> usize);
    black_box(<String as fmt::Display>::fmt as *const ());
    black_box(<&String as fmt::Display>::fmt as *const ());
}
