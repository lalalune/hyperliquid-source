//! Final crate: links the functions with thin LTO. Compiled, never run. MIT.
mod jem;
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;
fn main() {
    let (f, g): (fn(&base::crit_msg::Options, std::fmt::Arguments<'_>), fn(constants::Chain, &str)) = std::hint::black_box((base::crit_msg::emit, base::crit_msg::configure));
    g(std::hint::black_box(constants::Chain::Mainnet), std::hint::black_box("a"));
    f(std::hint::black_box(&base::crit_msg::Options { every: None, a: false, bug: false, c: false, validators_only: false, unless_paused: false, after_start: false }), format_args!("{}", std::hint::black_box(1)));
}
