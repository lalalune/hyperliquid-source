// MIT. RE-011 #3922. Generic request fields, compile only.
use http::request::Builder;
use std::hint::black_box;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[inline(never)]
pub fn request_headers(mut builder: Builder, headers: &[(&str, &str)]) -> Builder {
    builder = builder.method(http::Method::POST).uri("/");
    builder = builder.header("content-type", "application/json");
    for (key, value) in headers {
        builder = builder.header(*key, *value);
    }
    builder
}

fn main() {
    black_box(evm_rpc_request_fields::another_value as *const ());
    black_box(request_headers as *const ());
}
