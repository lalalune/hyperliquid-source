//! Keep the integrated bucket conversion reachable for the offline ThinLTO comparison.
use node115_base::bucket_guard::BucketGuard;
use node115_base::time::NaiveDateTime;

#[no_mangle]
pub fn bucket_timestamp(guard: &BucketGuard) -> NaiveDateTime {
    guard.last_bucket_start_time()
}
