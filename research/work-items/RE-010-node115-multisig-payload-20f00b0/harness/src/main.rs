#![forbid(unsafe_code)]

#[global_allocator]
static ALLOC: jem_abi::Jemalloc = jem_abi::Jemalloc;

#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct DelayedAction {
    #[allow(dead_code)]
    action: deps_requests::Action,
    #[allow(dead_code)]
    ts: u64,
}

#[inline(never)]
fn boxed_marker<T>(n: usize) -> bool {
    std::hint::black_box(Box::new(core::marker::PhantomData::<T>));
    n > 256
}

fn main() {
    let mut k = 0usize;
    for a in std::env::args() {
        k += a.len();
        let b = boxed_marker::<deps_requests::types::MultiSigPayload>(k);
        let d = std::hint::black_box(serde_json::from_str::<DelayedAction>(&a)).is_ok();
        let j = std::hint::black_box(serde_json::from_str::<deps_requests::Action>(&a)).is_ok();
        println!("{} {} {}", b, d, j);
    }
}
