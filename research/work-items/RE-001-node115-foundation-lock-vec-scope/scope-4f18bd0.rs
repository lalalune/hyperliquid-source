// Second probe, for 0x4f18bd0: unit result (tail-call bypass) and an
// environment owning Option<(Arc, String, u64)> whose None skips every drop.
pub mod chans {
    use super::*;
    use std::hint::black_box;
    #[inline(never)]
    #[track_caller]
    pub fn drive2(id: &LockId, x: &[u64; 2], a: bool) {
        let job: Option<(std::sync::Arc<[u64; 4]>, String, u64)> = black_box(None);
        let y = black_box([0u64; 4]);
        let env = (job, x, &y);
        scope(id, #[inline(never)] move || work(env), a);
    }
}
