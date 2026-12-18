use jsonrpsee_types::ErrorObjectOwned;

#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub trait RpcError: std::error::Error {
    fn as_object(&self) -> ErrorObjectOwned;
}

impl RpcError for ErrorObjectOwned {
    fn as_object(&self) -> ErrorObjectOwned {
        self.clone()
    }
}

fn retain(e: &ErrorObjectOwned) -> &dyn RpcError {
    e
}

fn main() {
    std::hint::black_box(retain as fn(&ErrorObjectOwned) -> &dyn RpcError);
}
