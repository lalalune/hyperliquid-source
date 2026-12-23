#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use k256::ecdsa::SigningKey;
#[inline(never)]
fn key(b: &k256::FieldBytes) -> Option<SigningKey> { SigningKey::from_bytes(b).ok() }
fn main() {
    let b = std::hint::black_box(k256::FieldBytes::default());
    std::hint::black_box(SigningKey::from_bytes as fn(&_) -> _);
    let _ = std::hint::black_box(key(&b).is_some());
}
