//! RE-009 #3923 (MIT). Direct-call driver for derived Clone impls of the RE-005-i3912-action-clone action model.
use node115_action_traits as A;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[unsafe(no_mangle)]
pub fn keep_multi_sig(a: &A::payloads::multi_sig::MultiSigAction, b: &A::payloads::multi_sig::MultiSigAction) {
    black_box(a.clone());
    black_box(b.clone());
}

#[unsafe(no_mangle)]
pub fn keep_action(a: &A::Action, b: &A::Action) {
    black_box(a.clone());
    black_box(b.clone());
}
