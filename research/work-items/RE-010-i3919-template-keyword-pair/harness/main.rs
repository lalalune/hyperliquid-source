//! Outcome template check of node #115 (0x4492f10). Independently written; names are descriptive. `company_*` functions only keep helpers out of line.
mod comp;
mod tmpl;
mod jemalloc;

use std::hint::black_box;
use jemalloc::Jemalloc;

#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

fn main() {
    let t: &tmpl::Template = black_box(leaked_template());
    black_box(tmpl::caller_a(t));
    black_box(tmpl::caller_b(t));
    black_box(tmpl::company_reserve(&mut black_box(Vec::new()), 3));
    black_box(tmpl::company_contains(&t.question, &t.description));
    black_box(comp::company_iter2(black_box(&Default::default())));
    black_box(comp::company_iter3(black_box(&Default::default())));
    black_box(comp::company_iter4(black_box(&Default::default())));
    black_box(comp::company_iter(black_box(&Default::default())));
}

fn leaked_template() -> &'static tmpl::Template {
    Box::leak(Box::new(tmpl::Template::default()))
}
