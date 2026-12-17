// MIT. Model the deque arm of the duration entry resolver.
include!("../duration-collector/collector.rs");

#[no_mangle]
pub fn put(q: &mut std::collections::VecDeque<(Key, [u64; 4])>, i: usize, k: Key, v: [u64; 4]) {
    q.insert(i, (k, v));
}
