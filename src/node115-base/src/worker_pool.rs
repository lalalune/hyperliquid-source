use std::{fmt::Debug, io, num::NonZeroUsize, thread};

/// Build a local pool using the sizing policy at #115 0x1563a60.
/// The builder receives half the available parallelism, bounded by the
/// two arguments in either order and finally raised to at least one.
/// The observed caller at 0x56496b3 passes 3 and 16.
///
/// # Panics
/// The supplied builder fails or the argument cache fails to initialize.
#[inline]
pub fn build_worker_pool<T, E: Debug>(
    a: usize,
    b: usize,
    build: impl FnOnce(usize) -> Result<T, E>,
) -> T {
    let count = bounded_workers(thread::available_parallelism(), a, b);
    let _ = crate::build_mode::cached_arguments();
    build(count.max(1)).unwrap()
}

#[inline]
fn bounded_workers(available: io::Result<NonZeroUsize>, a: usize, b: usize) -> usize {
    let half = match available {
        Ok(n) => n.get() / 2,
        Err(error) => {
            drop(error);
            0
        }
    };
    let upper = a.max(b);
    let lower = a.min(b);
    half.clamp(lower, upper)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn halves_before_clamping_and_accepts_reversed_bounds() {
        for (a, b) in [(3, 16), (16, 3)] {
            for (available, expected) in [
                (1, 3),
                (5, 3),
                (6, 3),
                (7, 3),
                (9, 4),
                (31, 15),
                (32, 16),
                (33, 16),
                (usize::MAX, 16),
            ] {
                assert_eq!(
                    bounded_workers(Ok(NonZeroUsize::new(available).unwrap()), a, b),
                    expected
                );
            }
            assert_eq!(
                bounded_workers(Err(io::Error::other("unavailable")), a, b),
                3
            );
        }
    }

    #[test]
    fn nonzero_floor_applies_even_to_an_upper_bound_of_zero() {
        assert_eq!(
            bounded_workers(Err(io::Error::other("unavailable")), 0, 0),
            0
        );
        assert_eq!(build_worker_pool(0, 0, Ok::<_, ()>), 1);
        assert_eq!(build_worker_pool(7, 7, Ok::<_, ()>), 7);
    }

    #[test]
    #[should_panic(expected = "pool failure")]
    fn reports_the_build_error() {
        build_worker_pool(1, 1, |_| Err::<(), _>("pool failure"));
    }
}
