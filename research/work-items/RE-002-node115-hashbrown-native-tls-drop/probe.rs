#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
fn erase<T: std::error::Error + 'static>(v:&T) -> &dyn std::error::Error { v }

fn main() {
    use std::hint::black_box;
    black_box(erase::<native_tls::Error> as fn(&native_tls::Error) -> &dyn std::error::Error);
    #[cfg(io)]
    black_box(erase::<std::io::Error> as fn(&std::io::Error) -> &dyn std::error::Error);
    #[cfg(ssl)]
    black_box(erase::<openssl::error::ErrorStack> as fn(&openssl::error::ErrorStack) -> &dyn std::error::Error);
}
