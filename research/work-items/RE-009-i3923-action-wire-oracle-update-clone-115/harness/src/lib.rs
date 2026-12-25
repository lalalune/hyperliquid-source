//! RE-009 #3923 (MIT). Vehicle for node #115 0x3bccc80 (and copies 0x5152900, 0x5ad0d90): derived Clone of
//! ValidatorL1UpdateReferenceOracleAction { oracle_pxs, external_perp_pxs: L1Map<String, String>, scalar_updates }.
//! The ring-or-tree map W comes from a second crate (l1/), as in RE-010-i3924-vote-row-clone.
//! Field types follow RE-005-i3912-action-clone action_traits_crate (payloads.rs, types.rs, unvalidated.rs).
use l1::W;
use std::hint::black_box;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone)]
pub struct DecimalString(pub String);
#[derive(Clone)]
pub struct UnvalidatedCollection<T>(pub T);
#[derive(Clone)]
pub struct ScalarUpdates {
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}
#[derive(Clone)]
pub struct ValidatorL1UpdateReferenceOracleAction {
    pub oracle_pxs: UnvalidatedCollection<W<String, String>>,
    pub external_perp_pxs: UnvalidatedCollection<W<String, String>>,
    pub scalar_updates: ScalarUpdates,
}

#[unsafe(no_mangle)]
pub fn keep(a: &ValidatorL1UpdateReferenceOracleAction, b: &ValidatorL1UpdateReferenceOracleAction) {
    black_box(a.clone());
    black_box(b.clone());
}
