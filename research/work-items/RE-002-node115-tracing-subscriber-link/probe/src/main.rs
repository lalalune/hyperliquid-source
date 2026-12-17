#[global_allocator]
static HEAP: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::hint::black_box;
use tracing_core::{callsite::{self, Callsite, DefaultCallsite}, dispatcher, field::{Value,Field,Visit}, subscriber::Interest, Dispatch};

fn keep<T: Value>() {
    black_box(T::record as fn(&T, &Field, &mut dyn Visit));
}
fn main() {
    black_box(DefaultCallsite::register as fn(&'static DefaultCallsite) -> Interest);
    black_box(callsite::rebuild_interest_cache as fn());
    black_box(callsite::register as fn(&'static dyn Callsite));
    black_box(dispatcher::set_global_default as fn(Dispatch) -> _);
    black_box(Dispatch::none());
    dispatcher::get_default(|d| black_box(d.current_span()));
    keep::<std::fmt::Arguments<'static>>();
    keep::<String>();
    keep::<u32>();
    keep::<bool>();
    keep::<usize>();
}
