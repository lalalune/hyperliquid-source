#![forbid(unsafe_code)]
use std::hint::black_box;
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn json(path: &String, error: serde_json::Error) -> anyhow::Error {
    report(format_args!("serde_json::from_str: {}: {error}", *path))
}

#[inline(never)]
fn read(path: &String, error: std::io::Error) -> anyhow::Error {
    report(format_args!("read_to_string: {}: {error}", *path))
}

fn main() {
    black_box(json as fn(_, _) -> _);
    black_box(read as fn(_, _) -> _);
    black_box(std::ptr::drop_in_place::<serde_json::Error> as unsafe fn(*mut serde_json::Error));
    black_box(std::ptr::drop_in_place::<std::io::Error> as unsafe fn(*mut std::io::Error));
}

#[inline(never)]
fn report(args: std::fmt::Arguments<'_>) -> anyhow::Error {
    if let Some(text) = args.as_str() {
        anyhow::Error::msg(text)
    } else {
        anyhow::Error::msg(std::fmt::format(args))
    }
}
