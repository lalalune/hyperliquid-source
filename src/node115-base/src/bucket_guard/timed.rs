use std::{collections::BTreeMap, ops::DerefMut, time::Instant};

/// External observer operations at 0x1548bb0 and 0x1547530. The observer
/// handles any network-dependent scaling of the first parameter.
pub trait BucketObserver: Sized {
    fn create(threshold: f64, name: &str) -> Self;
    fn configure(self, secondary: f64, limit: u64) -> Self;
    #[track_caller]
    fn record(&mut self, count: u64, seconds: f64);
}

/// The name, both settings and the already computed flag at offset 32.
#[must_use]
pub struct BucketDecision<'a> {
    pub(super) name: &'a str,
    pub(super) threshold: f64,
    pub(super) secondary: f64,
    pub(super) due: bool,
}

impl BucketDecision<'_> {
    /// Run at most once. Only the work is timed, including neither the lock
    /// wait nor observer creation. A panic skips recording and leaves the
    /// earlier bucket advance in effect.
    #[inline(never)]
    pub fn run<T: BucketObserver, G: DerefMut<Target = BTreeMap<String, T>>>(
        self,
        work: impl FnOnce(),
        acquire: impl FnOnce() -> G,
    ) -> bool {
        if self.due {
            let start = Instant::now();
            work();
            let elapsed = start.elapsed().as_secs_f64();
            let seconds = if elapsed.is_finite() { elapsed } else { 0.0 };
            let mut map = acquire();
            let observer = map.entry(self.name.to_owned()).or_insert_with(|| {
                make_observer::<T>(&self.name, &self.threshold, &self.secondary)
            });
            observer.record(1, seconds);
        }
        self.due
    }
}

// The vacant branch at 0x37040bb receives references to all three fields.
#[inline(always)]
fn make_observer<T: BucketObserver>(name: &&str, threshold: &f64, secondary: &f64) -> T {
    T::create(*threshold, &format!("bucket_guard/{}", *name)).configure(*secondary, 10)
}
