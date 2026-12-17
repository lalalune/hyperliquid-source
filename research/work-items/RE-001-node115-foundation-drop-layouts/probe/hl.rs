#[cfg(build = "one")] use one as node;
#[cfg(build = "many")] use many as node;
#[cfg(build = "many_iters")] use many_iters as node;
#[global_allocator]
static A: base::Jemalloc = base::Jemalloc;
fn main() { node::keep(); node::keep2(); node::keep3(); }
