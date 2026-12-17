#![forbid(unsafe_code)]
use core::future::Future;
use core::hint::black_box;
use core::marker::PhantomData;
use core::pin::Pin;
use core::task::{Context, Poll};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub trait Mk {
    fn mk() -> Self;
}
impl Mk for () { fn mk() -> Self {} }
impl Mk for String { fn mk() -> Self { String::new() } }
impl Mk for Result<(), String> { fn mk() -> Self { Ok(()) } }

pub struct HeavyField(pub u64);
impl Drop for HeavyField {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(self.0);
        if black_box(false) {
            panic!("h");
        }
    }
}

#[repr(align(8))]
pub struct HeavyFut<const N: usize, O> {
    pub f1: HeavyField,
    pub f2: HeavyField,
    pub f3: HeavyField,
    pub f4: HeavyField,
    pub buf: [u8; N],
    pub _m: PhantomData<O>,
}
impl<const N: usize, O: Unpin + Mk> Future for HeavyFut<N, O> {
    type Output = O;
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<O> {
        let this = self.get_mut();
        black_box(&mut this.buf);
        black_box(cx);
        if black_box(true) { Poll::Ready(O::mk()) } else { Poll::Pending }
    }
}

fn spawn_heavy<const N: usize, O: Send + Unpin + Mk + 'static>(rt: &tokio::runtime::Runtime) {
    let h = rt.spawn(HeavyFut::<N, O> {
        f1: HeavyField(1),
        f2: HeavyField(2),
        f3: HeavyField(3),
        f4: HeavyField(4),
        buf: [0u8; N],
        _m: PhantomData,
    });
    black_box(h.abort_handle());
    let _ = black_box(rt.block_on(h));
}

fn main() {
    let mt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .build()
        .unwrap();
    macro_rules! sp {
        ($n:expr, $o:ty) => {
            if black_box(false) {
                spawn_heavy::<$n, $o>(&mt);
            }
        };
    }
    // Exact 26 winning HeavyFut layouts reproducing 0x2b1xxxx tokio::runtime::task::raw FDEs under cgu=1
    sp!(336, Result<(), String>);
    sp!(368, ());
    sp!(368, Result<(), String>);
    sp!(560, ());
    sp!(584, Result<(), String>);
    sp!(624, ());
    sp!(824, String);
    sp!(856, ());
    sp!(888, Result<(), String>);
    sp!(896, Result<(), String>);
    sp!(912, ());
    sp!(968, ());
    sp!(1192, ());
    sp!(1216, String);
    sp!(1784, ());
    sp!(2328, String);
    sp!(2352, ());
    sp!(3288, Result<(), String>);
    sp!(3296, Result<(), String>);
    sp!(4056, ());
    sp!(4568, Result<(), String>);
    sp!(4600, ());
    sp!(5272, Result<(), String>);
    sp!(5304, String);
    sp!(12256, Result<(), String>);
    sp!(12280, ());
}
