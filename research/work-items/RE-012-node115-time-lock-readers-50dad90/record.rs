#[derive(Debug, serde::Deserialize)]
pub struct VisorTimeLock {
    seen_time: [u32; 3],
    binary_hash: [u8; 32],
    socially_verified: bool,
    #[serde(default)]
    quorum_verified: bool,
}
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<VisorTimeLock> {
    model::read_from_file::<VisorTimeLock>(path)
}
