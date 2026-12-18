use alloy_primitives::B256 as Word;
use std::borrow::Cow;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only the type error is constructed. Other variants supply the tag range
// and storage for the layout probe. Their contents have no semantic claim.
pub enum Error {
    TypeCheckFail(Cow<'static, str>, String),
    Storage([u8; 64]),
    B, C, D, E, F, G, H, I, J, K,
}
pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    #[cold]
    #[inline]
    pub fn type_check_fail(data: &[u8], desc: &'static str) -> Self {
        Self::TypeCheckFail(Cow::Borrowed(desc), const_hex::encode(data))
    }
}

#[allow(dead_code)]
#[path = "../RE-011-node115-evm-identity-batch-6/harness/vendor/alloy-sol-types-1.6.1/src/utils.rs"]
mod utils;

fn main() {
    use std::hint::black_box;
    let word = black_box(Word::ZERO);
    let _ = black_box(utils::as_offset(&word));
    let _ = black_box(utils::as_offset(black_box(&word)));
    black_box(const_hex::encode(black_box(&word[..])));
}
