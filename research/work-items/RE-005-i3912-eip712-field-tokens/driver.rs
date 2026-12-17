#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

use std::hint::black_box;
fn main() {
    let a = black_box(fields::Abstraction::Disabled);
    let t = fields::abstraction_token(&a);
    let _s = fields::abstraction_string(&a);
    let n = fields::agent_name_token(black_box(&None));
    println!("{:?} {:?}", t, n);
}
