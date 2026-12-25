//! Preserve both erased interfaces created by the production task.
//! Compiled to a relocatable object only. Nothing polls this future.
#![allow(dead_code)]
mod production;
mod scheduled;

#[inline(never)]
fn check() {
    std::hint::black_box(());
}

pub fn periodic_task() -> scheduled::Task {
    Box::pin(production::periodic(check, tokio::time::sleep))
}
