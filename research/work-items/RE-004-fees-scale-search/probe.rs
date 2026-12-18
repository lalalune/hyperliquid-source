// SPDX-License-Identifier: MIT
//! RE-004 #3913, bounded Rayon search model. Only link into a static archive.
use rayon::prelude::*;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Layout hypotheses. The fourth captured address is opaque.
pub enum Failure {
    A(String),
    B(String),
}

pub struct Inputs<'a> {
    pub captures: [&'a u8; 6],
    pub scales: [f64; 6],
}

// External operation, deliberately unresolved. No claim about the numerical kernel.
unsafe extern "Rust" {
    fn classify(inputs: &[&u8; 6], scale: f64, quantity: u64) -> Option<Failure>;
}

/// # Safety
/// All captures must meet the external classifier's lifetime, reference,
/// layout and cross-thread access requirements for the complete search.
#[unsafe(no_mangle)]
pub unsafe fn fee_bridge(x: Inputs<'_>) -> Option<Failure> {
    expose(
        x.scales
            .into_par_iter()
            .flat_map(|scale| {
                (1..=10_000_000u64)
                    .into_par_iter()
                    .map(move |n| (scale, n))
            })
            .filter_map(move |(scale, n)| unsafe { classify(&x.captures, scale, n) }),
    )
}

#[inline(never)]
fn search<I: ParallelIterator<Item = Failure>>(rows: I) -> Option<Failure> {
    rows.find_first(|_| true)
}

// Force the compiler to retain the return ABI of this specialization.
fn expose<I: ParallelIterator<Item = Failure>>(rows: I) -> Option<Failure> {
    #[cfg(not(direct))]
    let entry = std::hint::black_box(search::<I> as fn(I) -> Option<Failure>);
    #[cfg(direct)]
    let entry = search::<I>;
    entry(rows)
}
