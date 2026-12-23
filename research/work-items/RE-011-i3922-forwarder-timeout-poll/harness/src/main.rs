// Clean-room rebuild of node 115 evm-rpc forwarder drop glue (Refs 3922). MIT.
// drop_174d300 is drop_in_place::<Result<http::Response<hyper::Body>, hyper::Error>> (hyper 0.14);
// the outlined Response, Body, Option<Box<Extra>>, HeaderMap, Extensions, h2 RecvStream,
// mpsc::Receiver and oneshot::Receiver drops it reaches are emitted in the same codegen unit
// and checked by ../verify.py; module md2 adds the Request<Body>, Parts and Uri drop users;
// module md3 drops a hyper::body::to_bytes(&mut Body) future (node 115 0x174d2a0);
// module md4 drops a tokio::time::Timeout of that future (node 115 0x174d8d0);
// module md5 drops a Timeout of a boxed dyn future (node 115 0x174f7f0);
// module md6 polls a Timeout of the to_bytes future out of line (node 115 0x16fbea0, packet RE-011-i3922-forwarder-timeout-poll).
// Cargo pins: hyper 0.14.16 (client, http1, http2, stream), http 0.2.12, bytes 1.11.1,
// futures-* 0.3.31, tokio =1.53.1 (full); Cargo.lock resolves h2 0.3.27.
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
use std::mem::ManuallyDrop;
type Resp = http::Response<hyper::Body>;
type R = Result<Resp, hyper::Error>;
pub mod md {
    use super::*;
    // The result drop under test.
    #[no_mangle]
    #[inline(never)]
    pub fn drop_174d300(r: &mut ManuallyDrop<R>) {
        unsafe { ManuallyDrop::drop(r) }
    }
    // Two more users of drop_in_place::<Response<Incoming>> in the same codegen unit
    // keep that drop outlined (node 115 tail-jumps to it at 0x174f040), and two users of
    // drop_in_place::<HeaderMap> keep that drop outlined inside it (node 115 calls 0x174e670).
    #[no_mangle]
    #[inline(never)]
    pub fn u1(r: &mut ManuallyDrop<Resp>) {
        unsafe { ManuallyDrop::drop(r) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn u2(r: &mut ManuallyDrop<(Resp, Resp)>) {
        unsafe { ManuallyDrop::drop(r) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn u3(r: &mut ManuallyDrop<http::HeaderMap>) {
        unsafe { ManuallyDrop::drop(r) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn u4(r: &mut ManuallyDrop<(http::HeaderMap, http::HeaderMap)>) {
        unsafe { ManuallyDrop::drop(r) }
    }
}
pub mod md2 {
    use std::mem::ManuallyDrop;
    // drop_in_place::<http::Request<hyper::Body>> (node 115 0x174eff0), plus one more
    // http::request::Parts drop user and one http::Uri drop user, so that the Parts drop
    // (node 115 0x174de10) stays outlined and keeps calling an outlined Uri drop.
    #[no_mangle]
    #[inline(never)]
    pub fn drop_174eff0(r: &mut ManuallyDrop<http::Request<hyper::Body>>) {
        unsafe { ManuallyDrop::drop(r) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn u5(r: &mut ManuallyDrop<http::request::Parts>) {
        unsafe { ManuallyDrop::drop(r) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn u6(r: &mut ManuallyDrop<http::Uri>) {
        unsafe { ManuallyDrop::drop(r) }
    }
}
pub mod md3 {
    use std::mem::ManuallyDrop;
    // drop_fut::<F> inlines drop_in_place::<F> for F = the hyper::body::to_bytes(&mut Body) future.
    #[inline(never)]
    pub fn drop_fut<F>(f: &mut ManuallyDrop<F>) {
        unsafe { ManuallyDrop::drop(f) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn drop_174d2a0(b: &mut hyper::Body) {
        let mut f = ManuallyDrop::new(hyper::body::to_bytes(b));
        drop_fut(&mut f);
    }
}
pub mod md4 {
    use std::mem::ManuallyDrop;
    // drop_t::<F> inlines drop_in_place::<F> for F = tokio::time::Timeout<to_bytes future>.
    #[inline(never)]
    pub fn drop_t<F>(f: &mut ManuallyDrop<F>) {
        unsafe { ManuallyDrop::drop(f) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn drop_174d8d0(b: &mut hyper::Body) {
        let d = std::time::Duration::from_secs(5);
        let mut f = ManuallyDrop::new(tokio::time::timeout(d, hyper::body::to_bytes(b)));
        drop_t(&mut f);
    }
}
pub mod md5 {
    use std::future::Future;
    use std::mem::ManuallyDrop;
    use std::pin::Pin;
    type BF = Pin<Box<dyn Future<Output = ()> + Send>>;
    // drop_v::<F> drops a tokio::time::Timeout<Pin<Box<dyn Future + Send>>>.
    #[inline(never)]
    pub fn drop_v<F>(f: &mut ManuallyDrop<F>) {
        unsafe { ManuallyDrop::drop(f) }
    }
    #[no_mangle]
    #[inline(never)]
    pub fn drop_174f7f0(f: BF) {
        let d = std::time::Duration::from_secs(5);
        let mut t = ManuallyDrop::new(tokio::time::timeout(d, f));
        drop_v(&mut t);
    }
}
pub mod md6 {
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    pub fn mk(b: &mut hyper::Body) -> impl Future<Output = Result<Result<bytes::Bytes, hyper::Error>, tokio::time::error::Elapsed>> + '_ {
        tokio::time::timeout(std::time::Duration::from_secs(5), hyper::body::to_bytes(b))
    }
    #[inline(never)]
    pub fn poll_t<F: Future>(f: Pin<&mut F>, cx: &mut Context<'_>) -> Poll<F::Output> {
        f.poll(cx)
    }
    #[no_mangle]
    #[inline(never)]
    pub fn poll_16fbea0(b: &mut hyper::Body, cx: &mut Context<'_>) -> bool {
        let f = mk(b);
        let mut f = std::pin::pin!(f);
        poll_t(f.as_mut(), cx).is_ready()
    }
}
fn main() {
    let r: *mut ManuallyDrop<R> = std::hint::black_box(std::ptr::null_mut());
    let a: *mut ManuallyDrop<Resp> = std::hint::black_box(std::ptr::null_mut());
    let b: *mut ManuallyDrop<(Resp, Resp)> = std::hint::black_box(std::ptr::null_mut());
    if std::hint::black_box(false) {
        unsafe {
            md::drop_174d300(&mut *r);
            md::u1(&mut *a);
            md::u2(&mut *b);
            md2::drop_174eff0(&mut *(b as *mut ManuallyDrop<http::Request<hyper::Body>>));
            md2::u5(&mut *(b as *mut ManuallyDrop<http::request::Parts>));
            md2::u6(&mut *(b as *mut ManuallyDrop<http::Uri>));
            md::u3(&mut *(b as *mut ManuallyDrop<http::HeaderMap>));
            md::u4(&mut *(b as *mut ManuallyDrop<(http::HeaderMap, http::HeaderMap)>));
            md3::drop_174d2a0(&mut *(b as *mut hyper::Body));
            md4::drop_174d8d0(&mut *(b as *mut hyper::Body));
            md5::drop_174f7f0(std::ptr::read(b as *const _));
            md6::poll_16fbea0(&mut *(b as *mut hyper::Body), &mut *(r as *mut std::task::Context));
        }
    }
}
