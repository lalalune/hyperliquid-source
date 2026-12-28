// SPDX-License-Identifier: MIT
// RE-012 #3927. Compile-only model of the 0x1158-byte future.

extern "Rust" {
    fn launch(s: String) -> Handle;
}
async fn inner(s: String) {
    black_box(s);
    let z = black_box([0u64; 4]);
    unsafe { launch(String::new()) }.await;
    black_box(z);
}
async fn w(k: u64, j: u64) {
    black_box((k, j));
    inner(black_box(String::new())).await;
}
async fn joined(x: std::time::Duration, p: Arc<Config>, q: Arc<Remote>, b: bool) {
    black_box((x, b));
    {
        let m = black_box(0u64);
        let bx = unsafe { get_box([0; 18]) };
        let v1 = black_box(String::new());
        let v2 = black_box(String::new());
        let v3 = black_box(String::new());
        w(0, 0).await;
        black_box((&m, &bx, &v1, &v2, &v3));
    }
    entry(p, q, black_box(false)).await;
    {
        let bx2 = unsafe { get_box([0; 18]) };
        let o = unsafe { pair() };
        let v4 = black_box(String::new());
        let v5 = black_box(String::new());
        w(1, 1).await;
        black_box((&bx2, &o, &v4, &v5));
    }
}
fn join_drop<T>(
    _: fn(std::time::Duration, Arc<Config>, Arc<Remote>, bool) -> T,
) -> unsafe fn(*mut T) {
    const { assert!(std::mem::size_of::<T>() == 0x1158) };
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_joined() -> *const () {
    join_drop(joined) as *const ()
}
