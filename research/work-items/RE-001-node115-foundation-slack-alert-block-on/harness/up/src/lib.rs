use std::sync::LazyLock;
pub struct Chain { pub a: [u64; 9], pub chain: u8 }
pub const LOCAL: u8 = 0x3e;
pub static CHAIN: LazyLock<Chain> = LazyLock::new(|| Chain { a: [std::env::args().count() as u64; 9], chain: std::env::args().count() as u8 });
#[repr(C)]
pub struct Config { pub a: [u64; 17], pub slack_token: Option<String>, pub b: [u64; 36] }
pub static CONFIG: LazyLock<Config> = LazyLock::new(|| Config { a: [std::env::args().count() as u64; 17], slack_token: std::env::args().nth(1), b: [std::env::args().count() as u64; 36] });
pub static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| tokio::runtime::Runtime::new().unwrap());
#[inline]
pub fn truncate(s: &mut String, max: usize) {
    if s.len() > max {
        let mut n = max;
        while !s.is_char_boundary(n) { n -= 1; }
        s.truncate(n);
    }
}
#[inline(never)]
pub fn duration_from_seconds(seconds: f64) -> std::time::Duration {
    std::time::Duration::try_from_secs_f64(seconds).unwrap_or_else(|_| {
        let micros = (seconds * 1_000_000.0).round();
        let bounded = if !micros.is_finite() { 0.0 } else if micros < 0.0 || micros > u64::MAX as f64 { micros.clamp(0.0, u64::MAX as f64) } else { micros };
        std::time::Duration::from_micros(bounded as u64)
    })
}
