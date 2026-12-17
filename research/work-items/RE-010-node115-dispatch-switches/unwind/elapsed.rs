// Magnitude and direction for the harness's nonnegative clock readings.
#[inline(never)]
fn elapsed(end: &Duration, start: &Duration) -> Result<Duration, Duration> {
    black_box((end, start));
    black_box(match end.checked_sub(*start) {
        Some(delta) => Ok(delta),
        None => Err(*start - *end),
    })
}
