//! Stand-in for one boxed request future of 0x2a00 bytes (its poll is 0x59f73d0, its drop 0x5958ef0).
use types::{Committed, QcError};
use std::future::Future;
use std::hint::black_box;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Request {
    call: [u64; 0x53f],
    state: u8,
}

/// The parts of one call that a destructor of the node releases (0x5958ef0 twice, a timer, one reference).
pub struct Call(u64);

impl Drop for Call {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.0) == 3 {
            panic!("{}", self.0);
        }
    }
}

impl Drop for Request {
    #[inline]
    fn drop(&mut self) {
        if self.state == 3 {
            match self.call[1] as u8 {
                0 => drop(Call(self.call[2])),
                3 => {
                    let _parts = [3, 4, 5].map(|i| Call(self.call[i]));
                    let _timer = (Call(self.call[7]), Call(self.call[8]));
                    let _owner = (Call(self.call[9]), Call(self.call[10]));
                    black_box(&self.call[11]);
                    self.call[6] = 0;
                }
                _ => {}
            }
        }
    }
}

macro_rules! work {
    ($x:expr; $($n:literal)*) => { $( $x = black_box($x ^ $n); )* };
}

impl Future for Request {
    type Output = Result<Vec<Committed>, QcError>;
    #[inline]
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = unsafe { self.get_unchecked_mut() };
        let mut x = this.call[1];
        work!(x; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
        work!(x; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
        work!(x; 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30);
        this.call[2] = x;
        black_box(cx);
        black_box(Poll::Pending)
    }
}

#[inline(never)]
pub fn users() {
    black_box(core::ptr::drop_in_place::<std::vec::IntoIter<Pin<Box<Request>>>> as unsafe fn(_));
}
