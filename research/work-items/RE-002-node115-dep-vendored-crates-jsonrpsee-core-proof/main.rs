use jsonrpsee_core::server::BatchResponseBuilder;
use jsonrpsee_types::Id;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    for delta in [-1isize, 0, 1] {
        let response = hl_jritoa_probe::resp_u64(Id::Number(1), black_box(7), 1024);
        let exact = response.to_json().get().len() + 2;
        let limit = exact.checked_add_signed(delta).unwrap();
        let mut batch = BatchResponseBuilder::new_with_limit(black_box(limit));
        match batch.append(response) {
            Ok(()) => {
                assert!(delta >= 0);
                let out = batch.finish();
                println!("limit={limit} ok {out:?}");
            }
            Err(err) => {
                assert!(delta < 0);
                println!("limit={limit} err {}", err.to_json().get());
            }
        }
    }
}
