use core::fmt::Debug;
use core::hint::black_box;
static X: u64 = 7;
static R: &u64 = &X;
#[no_mangle]
pub fn ref_debug() -> &'static dyn Debug { black_box(&R) }
