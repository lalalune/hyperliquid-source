// Clean-room rebuild of node 115 evm-rpc forwarder drop glue (Refs 3922). MIT.
// drop_174d300 is drop_in_place::<Result<http::Response<hyper::Body>, hyper::Error>> (hyper 0.14);
// the outlined Response, Body, Option<Box<Extra>>, HeaderMap, Extensions, h2 RecvStream,
// mpsc::Receiver and oneshot::Receiver drops it reaches are emitted in the same codegen unit
// and checked by ../verify.py.
// Cargo pins: hyper 0.14.16 (client, http1, http2, stream), http 0.2.12, bytes 1.11.1,
// futures-* 0.3.31; Cargo.lock resolves h2 0.3.27.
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
fn main() {
    let r: *mut ManuallyDrop<R> = std::hint::black_box(std::ptr::null_mut());
    let a: *mut ManuallyDrop<Resp> = std::hint::black_box(std::ptr::null_mut());
    let b: *mut ManuallyDrop<(Resp, Resp)> = std::hint::black_box(std::ptr::null_mut());
    if std::hint::black_box(false) {
        unsafe {
            md::drop_174d300(&mut *r);
            md::u1(&mut *a);
            md::u2(&mut *b);
            md::u3(&mut *(b as *mut ManuallyDrop<http::HeaderMap>));
            md::u4(&mut *(b as *mut ManuallyDrop<(http::HeaderMap, http::HeaderMap)>));
        }
    }
}
