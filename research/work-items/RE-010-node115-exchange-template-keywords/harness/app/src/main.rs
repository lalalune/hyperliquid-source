#![forbid(unsafe_code)]

mod comp;
mod tmpl;

use std::hint::black_box;
use tikv_jemallocator::Jemalloc;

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
