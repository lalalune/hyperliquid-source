use std::hint::black_box;
type Tracked = serde_path_to_error::Error<serde_json::Error>;

#[global_allocator]
static GLOBAL: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn boxed(e: Tracked) -> Box<dyn std::error::Error + Send + Sync> {
    e.into()
}

fn main() {
    black_box(boxed as *const ());
    black_box(std::ptr::drop_in_place::<Tracked> as *const ());
    black_box(std::ptr::drop_in_place::<std::io::Error> as *const ());
}
