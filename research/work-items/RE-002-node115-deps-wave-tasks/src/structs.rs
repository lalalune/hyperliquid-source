//! Hand-written futures with an out-of-line destructor.
use super::{keep, one, touch, BoxError, Joined, Make};
use std::{future::Future, hint::black_box, pin::Pin, task::{Context, Poll}};

/// One concrete future of `$words` words. It is not generic, so like an async block it stays private to the
/// crate and is called directly. Body and destructor stay out of line, like those of a large async block.
macro_rules! work { ($out:ty, $words:expr) => {
    struct Work([u64; $words]);
    impl Future for Work {
        type Output = $out;
        #[inline(never)]
        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<$out> {
            touch(&mut self.0);
            let cx = black_box(cx);
            if self.0[0] > 2 {
                self.0[0] -= 1;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(<$out>::make(self.0[0]))
        }
    }
    impl Drop for Work {
        #[inline(never)]
        fn drop(&mut self) { touch(&mut self.0); }
    }
    impl Work {
        #[allow(dead_code)] // only the blocking tasks call it
        #[inline(never)]
        fn run(self) -> $out { <$out>::make(black_box(&self.0)[0]) }
    }
} }

/// A capture with the 16-byte alignment that moves the stage of one blocking task to +0x40.
#[repr(align(16))]
struct Wide([u64; 70]);
impl Drop for Wide {
    #[inline(never)]
    fn drop(&mut self) { touch(&mut self.0); }
}
/// Word counts are the stage sizes read from #115, less the eight-byte tag.
macro_rules! sizes { ($h:ident $n:ident $name:ident $out:ty) => {
    #[inline(never)]
    fn $name($h: &mut Joined, $n: u64) {
        sizes!(@spawn $h $n $out; 32 40 48 56 72 88 120 128 160 352 392 408 512 608 864 928 944 1008 1192 1784 2344 3336 4072 4600 5296 12288);
        sizes!(@block $h $n $out; 1 2 3 4 5 6 7 8 10 12 16 43 44 48 49 75 76 105 107 108 123 125 126);
        let mut wide = Wide([black_box($n); 70]);
        keep($h, tokio::task::spawn_blocking(move || { touch(&mut wide.0); <$out>::make(wide.0[0]) }));
    }
};
(@spawn $h:ident $n:ident $out:ty; $($bytes:literal)*) => { $({
    work!($out, ($bytes - 8) / 8);
    one($h, Work([black_box($n); ($bytes - 8) / 8]));
})* };
(@block $h:ident $n:ident $out:ty; $($words:literal)*) => { $({
    work!($out, $words);
    let work = Work([black_box($n); $words]);
    keep($h, tokio::task::spawn_blocking(move || work.run()));
})* } }
kinds!();
