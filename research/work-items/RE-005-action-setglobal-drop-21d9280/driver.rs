//! RE-005 #3912. Compile the two price cleanups with the existing map model.
use node115_alt_trading_action_serialize::{
    payloads::SetGlobalAction,
    types::{DecimalString, L1Map, UnvalidatedCollection},
};
use std::{hint::black_box, mem::ManuallyDrop};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Only a price inside the vector uses the single signed capacity test.
// This is a model of that distinction, not a claim about original Rust types.
struct OraclePrice(Option<ManuallyDrop<DecimalString>>);

impl Drop for OraclePrice {
    #[inline]
    fn drop(&mut self) {
        if let Some(price) = &mut self.0 {
            // An empty string can still own storage. Zero capacity owns none.
            if price.0.capacity() != 0 {
                // SAFETY: private owner, only accessed while live. This is the
                // sole destruction site. The field has no automatic drop glue.
                unsafe { ManuallyDrop::drop(price) }
            }
        }
    }
}

#[allow(dead_code)]
struct GlobalPrices {
    pxs: UnvalidatedCollection<Vec<(OraclePrice, OraclePrice)>>,
    external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
    usdt_usdc_px: Option<DecimalString>,
    native_px: Option<DecimalString>,
}

const _: () = {
    assert!(size_of::<OraclePrice>() == 24);
    assert!(size_of::<GlobalPrices>() == 104);
    assert!(size_of::<SetGlobalAction>() == size_of::<GlobalPrices>());
    assert!(std::mem::offset_of!(GlobalPrices, external_perp_pxs) == 24);
    assert!(std::mem::offset_of!(GlobalPrices, usdt_usdc_px) == 56);
    assert!(std::mem::offset_of!(GlobalPrices, native_px) == 80);
};

fn main() {
    black_box(std::ptr::drop_in_place::<GlobalPrices> as unsafe fn(*mut GlobalPrices));
    black_box(std::ptr::drop_in_place::<SetGlobalAction> as unsafe fn(*mut SetGlobalAction));
}
