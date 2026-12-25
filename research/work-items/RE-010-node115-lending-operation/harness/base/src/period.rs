//! `base/src/bucket_guard/period_counter.rs`: only the signature of `record` (0x420bdc0) is modelled.
#[derive(Clone, Copy)] pub struct Time(pub [u32; 3]);
#[derive(Clone, Copy)] pub struct Limit(pub u64, pub u64);
#[derive(Default)] pub struct PeriodCounter(pub [u64; 4]);
impl PeriodCounter {
    #[inline(never)]
    pub fn record(&mut self, now: &Time, limit: Limit) -> bool { if std::hint::black_box(false) { panic!() } std::hint::black_box((&mut *self, now, limit)); std::hint::black_box(true) }
}
