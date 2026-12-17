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

#[inline(never)]
fn may_panic(v: u64) -> u64 {
    if v == 7 { panic!("seven") }
    v + 1
}

enum Out {
    A(Vec<String>, [u64; 120]),
    B(String),
    C(std::collections::BTreeMap<u64, String>),
}

#[inline(never)]
fn blocking_out(s: String, a: std::sync::Arc<u64>, pod: [u64; 120]) -> tokio::task::JoinHandle<Out> {
    tokio::task::spawn_blocking(move || {
        let n = may_panic(*a + pod[(*a as usize) % 120]) as usize;
        if n == 0 { Out::B(s) } else if n == 1 { Out::C(std::collections::BTreeMap::from([(1, s)])) } else { Out::A(vec![s], [n as u64; 120]) }
    })
}

fn main() {
    let ctx = hl_resid_btmap::Ctx { base: 3 };
    let name = String::from("db");
    println!("{:?}", hl_resid_btmap::build_map(&ctx, &name, std::env::args().count() > 2));
    println!("{}", hl_resid_btmap::ballast::run(std::env::args().count() as u64));
    let _ = &ALLOC;
    for a in std::env::args() {
        let e = adhoc(a.clone());
        println!("{:?}", anyhow_ref_dyn(&&e));
        println!("{}", string_ref_display(&&a));
    }
    let io = std::io::Error::other("x");
    println!("{:?}", io_ref_dyn(&&io));
    let rt = tokio::runtime::Runtime::new().unwrap();
    let r = rt.block_on(blocking_out(String::from("x"), std::sync::Arc::new(3), [5; 120])).unwrap();
    if let Out::A(_, v) = r { println!("{}", v[0]); }
}
