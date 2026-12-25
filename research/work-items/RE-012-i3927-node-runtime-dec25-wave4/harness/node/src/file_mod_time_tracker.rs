//! Layout stand-in of the watched-file loader, 0x68 bytes.
use std::hint::black_box;
#[repr(C)]
pub struct FileModTimeTracker<T> {
    path: String,
    value: T,
    checks: [u64; 5],
    error: Option<anyhow::Error>,
}
pub struct FirewallIps(pub base::l1_map::L1Map<u64, String>);
impl<T> FileModTimeTracker<T> {
    #[track_caller]
    pub fn load() -> anyhow::Result<Self> {
        let at = std::panic::Location::caller();
        let value = black_box(None::<T>).ok_or_else(|| anyhow::anyhow!("{at}"))?;
        Ok(Self { path: at.to_string(), value, checks: black_box([0; 5]), error: black_box(None) })
    }
}
