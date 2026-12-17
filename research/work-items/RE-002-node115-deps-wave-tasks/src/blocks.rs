//! Async blocks: private bodies and several suspension points.
use super::{keep, one, touch, BoxError, Joined, Make};
use std::{future::Future, hint::black_box, pin::Pin, task::{Context, Poll}};

/// State held across suspension points.
struct Held<const W: usize>([u64; W]);
impl<const W: usize> Drop for Held<W> {
    /// Several calls that may unwind, so that the drop glue stays a function of its own.
    #[inline]
    fn drop(&mut self) {
        touch(&mut self.0);
        touch(&mut self.0[..1]);
        touch(&mut self.0);
        touch(&mut self.0[..1]);
        touch(&mut self.0);
        touch(&mut self.0[..1]);
    }
}
struct Yield(bool);
impl Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 { return Poll::Ready(()); }
        self.0 = true;
        black_box(cx).waker().wake_by_ref();
        Poll::Pending
    }
}

/// Word counts are the stage sizes read from #115, less the eight-byte tag.
macro_rules! sizes { ($h:ident $n:ident $name:ident $out:ty) => {
    #[inline(never)]
    fn $name($h: &mut Joined, $n: u64) {
        sizes!(@spawn $h $n $out; 32 40 48 56 72 88 120 128 160 352 392 408 512 608 864 928 944 1008 1192 1784 2344 3336 4072 4600 5296 12288);
        sizes!(@block $h $n $out; 1 2 3 4 5 6 7 8 10 12 16 43 44 48 49 75 76 105 107 108 123 125 126);
    }
};
(@spawn $h:ident $n:ident $out:ty; $($bytes:literal)*) => { $({
    // The block holds its captures plus two words of state, so it fills the stage exactly.
    let mut held = Held([black_box($n); ($bytes - 24) / 8]);
    one($h, async move {
        sizes!(@steps held; 1 2 3 4 5 6 7 8);
        <$out>::make(held.0[0])
    });
})* };
(@block $h:ident $n:ident $out:ty; $($words:literal)*) => { $({
    let mut held = Held([black_box($n); $words]);
    keep($h, tokio::task::spawn_blocking(move || {
        sizes!(@touches held; 1 2 3 4 5 6 7 8);
        <$out>::make(held.0[0])
    }));
})* };
(@steps $held:ident; $($step:literal)*) => { $(touch(&mut $held.0); Yield($step > 8).await;)* };
(@touches $held:ident; $($step:literal)*) => { $(touch(&mut $held.0); black_box($step);)* } }
kinds!();
