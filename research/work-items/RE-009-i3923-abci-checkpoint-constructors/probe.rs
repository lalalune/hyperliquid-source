#![allow(dead_code)]
use std::sync::LazyLock;
type Hash = ([u8; 2048], u64, u64);
#[repr(C)]
pub struct Context([u64; 4], [u64; 27]);
#[repr(C)]
pub struct Table(Context, Hash);
unsafe extern "Rust" {
    fn ext_scan(db: &[u64; 27], size: usize, init: Hash) -> Hash;
    fn ext_drop(db: &mut Context);
    fn ext_init() -> String;
}
static MODE: LazyLock<String> = LazyLock::new(|| unsafe { ext_init() });
impl Drop for Context {
    #[inline(never)]
    fn drop(&mut self) {
        unsafe { ext_drop(self) }
    }
}
#[inline(never)]
fn scan(db: &[u64; 27], size: usize, init: Hash) -> Hash {
    unsafe { ext_scan(db, size, init) }
}
#[no_mangle]
pub fn load(ctx: Context, record: Option<Hash>) -> Table {
    if let Some(ref h) = record {
        LazyLock::force(&MODE);
        return Table(ctx, *h);
    }
    LazyLock::force(&MODE);
    let start = std::time::Instant::now();
    let h = scan(&ctx.1, 1_000_000, ([0; 2048], 0, 0));
    LazyLock::force(&MODE);
    {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h.0);
        let _digest = hasher.finalize();
    }
    let _elapsed = start.elapsed();
    Table(ctx, h)
}
fn main() {
    std::hint::black_box([load as *const (), scan as *const ()]);
}
