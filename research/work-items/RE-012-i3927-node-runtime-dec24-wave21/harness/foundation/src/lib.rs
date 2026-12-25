//! Stand-ins that #115 reaches through GOT slots, so they live in another crate.
use std::sync::Arc;
pub struct Shared(pub [u64; 20]);
unsafe extern "Rust" {
    fn shared_drop(p: *mut u64);
}
impl Drop for Shared {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { shared_drop(&mut self.0[0]) }
    }
}
#[inline(never)]
pub fn release(v: Arc<Shared>) {
    drop(v)
}
pub struct Site {
    pub file: &'static str,
    pub line: u32,
}
#[inline(never)]
pub fn site_name(site: Site) -> String {
    format!("{}:{}", site.file, site.line)
}
