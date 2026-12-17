//! Compile-only row projections for node #115 at 0x231ab80.
#![forbid(unsafe_code)]

use scopeguard::ScopeGuard;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[cfg(not(array))]
type Pair = (String, String);
#[cfg(array)]
type Pair = [String; 2];

#[inline(never)]
fn reduce<F: FnOnce(Pair)>(rows: &mut Vec<ScopeGuard<Pair, F>>) {
    rows.dedup_by(|later, first| {
        #[cfg(not(array))]
        let equal = later.0 == first.0;
        #[cfg(array)]
        let equal = later[0] == first[0];
        if !equal {
            return false;
        }
        #[cfg(not(keep_first))]
        std::mem::swap(later, first);
        true
    });
}

fn address<F: FnOnce(Pair)>(_: F) -> *const () {
    const { assert!(std::mem::size_of::<ScopeGuard<Pair, F>>() == 48) }
    reduce::<F> as *const ()
}

fn main() {
    #[cfg(any(whole, array))]
    let entry = address(drop);
    #[cfg(not(any(whole, array)))]
    let entry = address(|(key, value)| {
        drop(key);
        drop(value);
    });
    std::hint::black_box(entry);
}
