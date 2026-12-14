//! Compile-only entry points. No path or file operation is evaluated.
use net_utils::rate_config::{
    TrackedMultiplier,
    file::{IpConfigFile, open},
};
use std::{fmt, hint::black_box};

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Report = fn(fmt::Arguments<'_>);
type Source = TrackedMultiplier<IpConfigFile<'static, Report>>;

fn main() {
    black_box(open::<Report> as *const ());
    black_box(Source::reload_if_changed as *const ());
}
