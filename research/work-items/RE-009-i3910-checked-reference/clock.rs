// The older EVM model declares this Rust-ABI import in an unrelated
// checkpoint default. Its sole caller passes a zero epoch. Provide actual
// elapsed milliseconds to make the complete harness link.
#[unsafe(export_name = "unix_millis")]
pub fn elapsed_since(epoch: &u64) -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(now.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_sub(*epoch)
}
