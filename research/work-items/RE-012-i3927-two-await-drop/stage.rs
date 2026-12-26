// SPDX-License-Identifier: MIT
// Compile only. The opaque leaf types come from the p01 probe.
include!("types.rs");
async fn wait_long(x: Unw<330, 133>) {
    drop(x);
    let l = leaf::<331, 145>();
    drop(Z::<332, 0>(0));
    let k = black_box(0u8);
    l.await;
    black_box(k);
}
async fn long(_a: [u64; 10], x: Unw<330, 133>, _b: [u64; 5]) {
    wait_long(x).await
}
async fn first() {
    long([0; 10], unw(), [0; 5]).await
}
async fn small() {
    leaf::<333, 19>().await
}
#[cfg(not(split))]
#[repr(C)]
struct Kept<F>(F, [u64; 8]);
#[cfg(not(split))]
async fn wait_short<F>(x: Kept<F>) {
    drop(x);
    let l = leaf::<334, 50>();
    drop(Z::<335, 0>(0));
    let k = black_box(0u8);
    l.await;
    black_box(k);
}
#[cfg(split)]
async fn wait_short<F>(x: F, _pad: [u64; 8]) {
    drop(x);
    let l = leaf::<334, 50>();
    drop(Z::<335, 0>(0));
    let k = black_box(0u8);
    l.await;
    black_box(k);
}
async fn second<F>(_a: [u64; 11], x: F, _b: u64) {
    #[cfg(not(split))]
    wait_short(Kept(x, [0; 8])).await;
    #[cfg(split)]
    wait_short(x, [0; 8]).await;
}
pub async fn operation() {
    first().await;
    second([0; 11], small(), 0).await
}
fn pin<T>(_: fn() -> T) -> unsafe fn(*mut T) {
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose() -> *const () {
    black_box((
        std::ptr::drop_in_place::<Unw<330, 133>> as *const (),
        std::ptr::drop_in_place::<Leaf<331, 145>> as *const (),
        std::ptr::drop_in_place::<Leaf<333, 19>> as *const (),
        std::ptr::drop_in_place::<Leaf<334, 50>> as *const (),
    ));
    pin(operation) as *const ()
}
