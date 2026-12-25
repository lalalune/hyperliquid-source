// MIT. Keep one Rust error conversion per link so a folded symbol cannot choose its name.
#![forbid(unsafe_code)]
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(parse)]
type Input = std::num::ParseIntError;
#[cfg(time)]
type Input = std::time::SystemTimeError;

#[cfg(msg)]
type Input = &'static str;

#[cfg(not(msg))]
#[inline(never)]
fn convert(e: Input) -> anyhow::Error {
    e.into()
}

#[cfg(msg)]
#[inline(never)]
fn convert(e: Input) -> anyhow::Error {
    anyhow::Error::msg(e)
}

fn main() {
    std::hint::black_box(convert as fn(Input) -> anyhow::Error);
}
