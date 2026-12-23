// MIT. Opaque leaves represent calls with unknown effects. Only drop glue is compared.
macro_rules! opaque {
    ($name:ident,$n:expr,$id:expr) => {
        struct $name([u64; $n]);
        impl Drop for $name {
            #[inline(never)]
            fn drop(&mut self) {
                unsafe { sink($id, self as *mut _ as P) }
            }
        }
        impl Future for $name {
            type Output = ();
            fn poll(self: Pin<&mut Self>, _: &mut Cx<'_>) -> Poll<()> {
                Poll::Pending
            }
        }
    };
}
#[cfg(not(larger))]
opaque!(Exchange, 156, 10);
#[cfg(larger)]
opaque!(Exchange, 157, 10);
opaque!(ExchangeStep, 174, 11);
opaque!(Transfer, 135, 12);
opaque!(TransferStep, 147, 13);
opaque!(Stream, 284, 14);
extern "Rust" {
    fn exchange_step(e: Exchange) -> ExchangeStep;
    fn transfer_step(e: Transfer) -> TransferStep;
}
async fn exchange0(e: Exchange) {
    let b = black_box(0u8);
    #[cfg(not(larger))]
    let extra = black_box([0u64; 4]);
    #[cfg(larger)]
    let extra = black_box([0u64; 3]);
    unsafe { exchange_step(e) }.await;
    black_box(extra);
    black_box(b);
}
async fn exchange1(copy: [u64; 3], e: Exchange, #[cfg(not(larger))] tail: u64) {
    exchange0(e).await
}
async fn first(copy: [u64; 3], d: u16, f: u8) {
    #[cfg(not(larger))]
    exchange1(copy, Exchange([0; 156]), 0).await;
    #[cfg(larger)]
    exchange1(copy, Exchange([0; 157])).await;
    let value = black_box(1u64);
    let p = unsafe { failure() };
    let q = unsafe { failure() };
    let r = unsafe { failure() };
    black_box((p, q, r));
    Stream([0; 284]).await;
    black_box(value);
}
async fn transfer0(e: Transfer) {
    let b = black_box(0u8);
    unsafe { transfer_step(e) }.await;
    black_box(b);
}
async fn transfer1(e: Transfer, copy: [u64; 5]) {
    transfer0(e).await
}
async fn transfer2(copy: [u64; 11]) {
    transfer1(Transfer([0; 135]), [0; 5]).await
}
async fn transfer3() {
    transfer2([0; 11]).await
}
async fn cycle() {
    let vec = Vec::<u32>::new();
    let copy = black_box([0u64; 8]);
    first([0; 3], 0, 0).await;
    transfer3().await;
    let value = black_box([0u64; 3]);
    sleep_outer().await;
    black_box((value, &vec, copy));
}
fn cycle_drop<T>(_: fn() -> T) -> unsafe fn(*mut T) {
    const {
        assert!(std::mem::size_of::<T>() == 4096);
    }
    std::ptr::drop_in_place::<T>
}
#[no_mangle]
pub fn expose_cycle() -> *const () {
    cycle_drop(cycle) as *const ()
}
