use std::hint::black_box;
use std::net::SocketAddr;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

fn main() {
    let a: SocketAddr = black_box("1.2.3.4:5").parse().unwrap();
    keep(net_utils::tcp::listener::listen(a));
    poll1(net_utils::tcp::listener::listen(a));
    keep(std::io::Error::last_os_error());
}

fn keep<T>(t: T) {
    black_box(core::ptr::drop_in_place::<T> as unsafe fn(*mut T));
    drop(black_box(Box::new(t)));
}

fn poll1<F: std::future::Future>(f: F) {
    let mut f = Box::pin(f);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    black_box(f.as_mut().poll(&mut cx).is_ready());
}
