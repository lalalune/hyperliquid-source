//! MIT. Compile-only drop layout. The retry, accept, client and table fields are stand-ins.
#![allow(dead_code)]
use std::{cell::UnsafeCell, hint::black_box, sync::Arc};
pub struct Value<const N: usize>(UnsafeCell<Box<dyn Send>>, [u64; N]);
impl<const N: usize> Drop for Value<N> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != N as u64)
    }
}
impl<const N: usize> Value<N> {
    fn make() -> Self {
        Self(UnsafeCell::new(Box::new(true)), [0; N])
    }
}
impl<const N: usize> Future for Value<N> {
    type Output = ();
    fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context) -> std::task::Poll<()> {
        std::task::Poll::Pending
    }
}
#[repr(C)]
struct Limit(Arc<tokio::sync::Semaphore>, Value<97>);
impl Limit {
    fn make() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(1)), Value::make())
    }
}
use socket::TcpListener;
mod socket {
    use std::hint::black_box;
    use std::os::fd::OwnedFd;
    #[repr(C)]
    struct Registration(char, Box<dyn Send>);
    impl Drop for Registration {
        #[inline(never)]
        fn drop(&mut self) {
            assert!(black_box(self.0) != 'x')
        }
    }
    pub struct TcpListener {
        fd: Option<OwnedFd>,
        registration: Registration,
        token: u32,
        extra: u32,
        flag: u32,
    }
    #[inline(never)]
    fn deregister(s: &mut TcpListener) {
        assert!(black_box(s).token != 11)
    }
    impl Drop for TcpListener {
        #[inline(always)]
        fn drop(&mut self) {
            deregister(self)
        }
    }
}
async fn retry(a: [u64; 5]) {
    Value::<37>::make().await;
    black_box(a);
}
async fn bind(b: [u8; 2]) -> TcpListener {
    #[cfg(not(short))]
    let f = black_box(true);
    #[cfg(short)]
    let f = ();
    retry([0; 5]).await;
    black_box((b, f));
    unreachable!()
}
#[unsafe(no_mangle)]
pub fn start(client: Value<2>, cx: &mut std::task::Context) {
    black_box(std::ptr::drop_in_place::<Value<54>> as *const ());
    let future = async move {
        let table = Value::<62>::make();
        let a = Limit::make();
        let b = Limit::make();
        let socket = bind([0; 2]).await;
        Value::<54>::make().await;
        black_box((&client, &table, &a, &b, &socket));
    };
    retain(future, cx)
}
fn retain<F: Future>(f: F, cx: &mut std::task::Context) {
    black_box(std::ptr::drop_in_place::<F> as *const ());
    let mut p = std::pin::pin!(f);
    let _ = p.as_mut().poll(cx);
}
