use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let input = black_box(br#"{"items":[2,4,"other"]}"#);
    let mut de = serde_json::Deserializer::from_slice(input);
    let result = serde_path_to_error::deserialize::<_, Vec<u32>>(&mut de);
    if let Err(err) = result {
        black_box(format!("{}", err.path()));
        black_box(format!("{err}"));
    }
}
