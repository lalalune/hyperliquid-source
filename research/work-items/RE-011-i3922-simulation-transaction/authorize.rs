//! RE-011 #3922. Typed witness for 0x22b1f80, already registered by RE-012.
use revm_context::{
    either::Either,
    transaction::{RecoveredAuthorization, SignedAuthorization},
};
type Authorization = Either<SignedAuthorization, RecoveredAuthorization>;

const _: () = {
    assert!(size_of::<SignedAuthorization>() == 0x88);
    assert!(size_of::<Authorization>() == 0x90);
    assert!(align_of::<Authorization>() == 8);
    assert!(!std::mem::needs_drop::<Authorization>());
};

// Two users preserve the shared allocator specialization in this codegen unit.
#[inline(never)]
pub fn signed(rows: Vec<SignedAuthorization>) -> Vec<Authorization> {
    rows.into_iter().map(Either::Left).collect()
}

#[inline(never)]
pub fn count(rows: Vec<SignedAuthorization>) -> usize {
    let items: Vec<Authorization> = rows.into_iter().map(Either::Left).collect();
    items.len()
}
