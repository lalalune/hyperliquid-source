use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

struct Payload<const N: usize>([u64; N]);
impl<const N: usize> Drop for Payload<N> {
    #[inline(never)]
    fn drop(&mut self) {
        black_box(&mut self.0);
    }
}
impl<const N: usize> Future for Payload<N> {
    type Output = ();
    #[inline(never)]
    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
        black_box(&self.0);
        Poll::Pending
    }
}

#[inline(never)]
fn submit<const N: usize>(task: Payload<N>) {
    drop(black_box(tokio::spawn(task)));
}

fn main() {
    black_box(submit::<14> as fn(_));
    black_box(submit::<19> as fn(_));
    black_box(submit::<43> as fn(_));
    black_box(submit::<63> as fn(_));
}
