#[inline(never)]
pub fn seconds(t: f64) -> std::time::Duration {
    std::time::Duration::from_secs_f64(t)
}
