#[repr(C)]
pub struct ReadCounter {
    pub interval_ms: std::num::NonZeroU64,
    pub bucket: u64,
    pub count: u64,
}

#[inline(never)]
#[no_mangle]
pub fn increment(s: &mut ReadCounter, observe: fn()) {
    let bucket = now_ms() / s.interval_ms.get();
    if bucket > s.bucket {
        s.bucket = bucket;
        s.count = 0;
        observe();
    }
    s.count = s.count.saturating_add(1);
}
