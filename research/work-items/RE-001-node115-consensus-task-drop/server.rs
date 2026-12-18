//! MIT. Compile-only drop layout. Consensus server. The opaque values model size, niches and drop order only.
#![allow(dead_code)]
use std::{hint::black_box, sync::Arc};
#[cfg(hidden)]
type Storage = std::cell::UnsafeCell<Box<dyn Send>>;
#[cfg(not(hidden))]
type Storage = Box<dyn Send>;
pub struct Value<const N: usize, const ID: usize = 0>(Storage, [u64; N]);
impl<const N: usize, const ID: usize> Drop for Value<N, ID> {
    #[inline(never)]
    fn drop(&mut self) {
        assert!(black_box(self.1[0]) != (N + ID) as u64)
    }
}
impl<const N: usize> Value<N> {
    fn make() -> Self {
        Self((Box::new(true) as Box<dyn Send>).into(), [0; N])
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
use shared::Ref;
#[repr(C)]
#[cfg(not(reverse))]
pub struct Pair(Ref<4>, Ref<5>);
#[cfg(reverse)]
#[repr(C)]
pub struct Pair(Ref<5>, Ref<4>);
pub struct Handles(Ref<8>, Ref<9>, Ref<9>);
const _: () = {
    assert!(size_of::<TcpListener>() == 40);
    assert!(size_of::<Limit>() == 800);
    assert!(size_of::<Triple>() == 1344);
};
type Triple = (Value<54>, Value<54>, Value<54>);
#[unsafe(no_mangle)]
pub fn entry(
    external: TcpListener,
    network: TcpListener,
    rpc: TcpListener,
    peer: Ref<1>,
    handles: Handles,
    sender: Value<3>,
    link: Ref<2>,
    tasks: Value<3, 1>,
    pair: Pair,
    writer: Ref<6>,
    cx: &mut std::task::Context,
) {
    let future = async move {
        let local: Ref<7> = Arc::new(shared::Cell(Box::new(true), [0; 7]));
        let limit = Limit::make();
        let triple: Triple = (Value::make(), Value::make(), Value::make());
        #[cfg(not(short))]
        let extra = black_box([0u64; 5]);
        #[cfg(short)]
        let extra = black_box([0u64; 4]);
        std::future::pending::<()>().await;
        black_box((
            &external, &network, &rpc, &peer, &handles, &sender, &link, &tasks, &pair, &writer,
            &local, &limit, &triple, &extra,
        ));
    };
    retain(future, cx);
}
fn retain<F: Future>(future: F, cx: &mut std::task::Context) {
    black_box(std::ptr::drop_in_place::<F> as *const ());
    let mut t = std::pin::pin!(future);
    let _ = t.as_mut().poll(cx);
}
