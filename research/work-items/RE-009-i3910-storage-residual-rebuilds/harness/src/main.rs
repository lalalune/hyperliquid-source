#![forbid(unsafe_code)]

use std::fmt;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn adhoc(s: String) -> anyhow::Error {
    anyhow::anyhow!(s)
}

#[inline(never)]
fn anyhow_ref_dyn<'a>(e: &'a &'a anyhow::Error) -> &'a dyn fmt::Debug {
    e
}

#[inline(never)]
fn io_ref_dyn<'a>(e: &'a &'a std::io::Error) -> &'a dyn fmt::Debug {
    e
}

#[inline(never)]
fn string_ref_display<'a>(s: &'a &'a String) -> &'a dyn fmt::Display {
    s
}

fn main() {
    let _ = &ALLOC;
    for a in std::env::args() {
        let e = adhoc(a.clone());
        println!("{:?}", anyhow_ref_dyn(&&e));
        println!("{}", string_ref_display(&&a));
    }
    let io = std::io::Error::other("x");
    println!("{:?}", io_ref_dyn(&&io));
}
