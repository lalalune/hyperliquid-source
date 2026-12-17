#![forbid(unsafe_code)]
use std::hint::black_box;
use std::sync::Arc;

// Cross-crate Arc::drop_slow via GOT for EnumBoxArcVec (0x5a4c620, 188 B)
pub struct ArcPayloadC(pub [u64; 6]);

#[inline(never)]
pub fn touch_arc_c(x: Arc<ArcPayloadC>) {
    black_box(x);
}
