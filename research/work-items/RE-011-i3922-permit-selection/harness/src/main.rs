#![forbid(unsafe_code)]
mod profiled_mutex;
use profiled_mutex::ProfiledMutex;
use sampler::{Limiter, Semaphore};
use std::sync::Arc;
#[inline(never)]
pub fn choose(m: &ProfiledMutex<Limiter>, alternate: &bool) -> (Arc<Semaphore>, f64) {
    m.compute(alternate)
}
fn main() {
    std::hint::black_box(choose as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use profiled_mutex::Profile;
    use sampler::Pool;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout() {
        assert_eq!(size_of::<Limiter>(), 136);
        assert_eq!(offset_of!(Limiter, pools), 104);
        assert_eq!(size_of::<Pool>(), 16);
        assert_eq!(
            offset_of!(ProfiledMutex<Limiter>, profile) + offset_of!(Profile, sample_timing),
            0x358
        );
    }

    #[test]
    fn each_pool_and_timeout_survive_unlock() {
        for sample_timing in [true, false] {
            let mut tracker = [0; 13];
            tracker[4] = 1.25f64.to_bits();
            tracker[6] = 0.5f64.to_bits();
            let pools = [5, 9].map(|count| Pool {
                semaphore: Arc::new(Semaphore([0; 5])),
                count,
            });
            let m = ProfiledMutex {
                inner: parking_lot::Mutex::new(Limiter { tracker, pools }),
                profile: Profile {
                    opaque: [0; 0x59],
                    sample_timing,
                },
            };
            for alternate in [true, false] {
                let (arc, seconds) = choose(&m, &alternate);
                let state = m.inner.try_lock().expect("lock released before return");
                assert!(Arc::ptr_eq(
                    &arc,
                    &state.pools[alternate as usize].semaphore
                ));
                assert_eq!(seconds, if alternate { 0.5 } else { 1.25 });
                assert_eq!(Arc::strong_count(&arc), 2);
            }
        }
    }

    #[test]
    fn sample_gate_and_divisor() {
        for enabled in [true, false] {
            let profile = Profile {
                opaque: [0; 0x59],
                sample_timing: enabled,
            };
            let mut draw = None;
            let value = profile.finish_sample(
                true,
                |divisor| {
                    draw = Some(divisor.get());
                    false
                },
                17,
            );
            assert_eq!(draw, enabled.then_some(50));
            assert_eq!(value, 17);
        }
    }
}
