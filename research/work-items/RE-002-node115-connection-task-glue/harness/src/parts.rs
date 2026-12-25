//! Stand-ins for the parts of a task whose own destructors are separate functions of the node. They have the size,
//! the niche and an unwinding destructor of the original, and no other claim is made about them.
use base::Part;
use std::future::Future;
use std::hint::black_box;
use std::marker::PhantomData;
use std::pin::Pin;
use std::task::{Context, Poll};
/// A small owner of two boxed parts and some plain words.
pub struct Pair<const N: usize, const TAG: u8> {
    first: Part,
    second: Part,
    words: [u64; N],
}
impl<const N: usize, const TAG: u8> Drop for Pair<N, TAG> {
    fn drop(&mut self) {
        black_box((N, TAG));
        black_box((TAG, N));
        black_box((N, TAG, N));
        black_box(&self.words);
    }
}
/// The same with one part.
pub struct Single<const TAG: u8> {
    first: Part,
    word: u64,
}
impl<const TAG: u8> Drop for Single<TAG> {
    fn drop(&mut self) {
        for i in 0..black_box(3u64) {
            black_box((TAG, i, self.word));
        }
        black_box((TAG, 1u8));
        black_box((TAG, 2u16));
        black_box((TAG, 3u32));
    }
}
/// N plain words between four boxed parts; M sets the niche, which decides the place of the field in its owner.
pub struct Bulk<const N: usize, const TAG: u8, M> {
    mark: M,
    first: Part,
    second: Part,
    third: Part,
    fourth: Part,
    words: [u64; N],
}
impl<const N: usize, const TAG: u8, M> Drop for Bulk<N, TAG, M> {
    fn drop(&mut self) {
        black_box((N, TAG));
    }
}
/// A niche at offset 0 with more free values than a Duration has.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Lead(char, u32);
/// The same place with fewer free values.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Flag(bool, u32);
#[inline(never)]
pub fn make<A, B>(a: A) -> B {
    black_box(&a);
    let f: fn(A) -> B = black_box(fail::<A, B>);
    f(a)
}
fn fail<A, B>(_: A) -> B {
    panic!()
}
/// One step of a connection: two nested futures that only hold plain values and the opaque innermost work.
pub async fn pause<O>(plan: [u64; 8], count: u32, kind: u8) -> O {
    attempt([plan[0], (count + kind as u32) as u64]).await
}
async fn attempt<O>(plan: [u64; 2]) -> O {
    make::<_, Delay<O>>(plan).await
}
pub type Delay<O> = Work<30, 9, O, u64>;
/// Awaited work as an opaque future.
pub struct Work<const N: usize, const R: u8, O, M>(Bulk<N, R, M>, PhantomData<fn() -> O>);
impl<const N: usize, const R: u8, O, M: Unpin> Future for Work<N, R, O, M> {
    type Output = O;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<O> {
        make((self, cx))
    }
}
/// Other owners of an I/O registration, so that its destructor keeps more than one caller.
#[inline(never)]
pub fn sockets() {
    black_box(std::ptr::drop_in_place::<tokio::net::TcpStream> as *const ());
    black_box(std::ptr::drop_in_place::<tokio::net::TcpListener> as *const ());
    black_box(std::ptr::drop_in_place::<tokio::net::UdpSocket> as *const ());
    black_box(std::ptr::drop_in_place::<tokio::net::UnixStream> as *const ());
}
