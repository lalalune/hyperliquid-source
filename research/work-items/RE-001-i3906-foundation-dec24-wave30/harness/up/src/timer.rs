//! Stand-in for the timer of tokio 1.x, with the field offsets that 0x5a44990 reads. MIT.
use std::{future::Future, pin::Pin, sync::Arc, task::{Context, Poll}, time::{Duration, Instant}};

pub struct Scheduler<const N: usize>([u64; 4], String, Vec<String>);
#[repr(u8)]
pub enum Handle {
    A(Arc<Scheduler<1>>),
    B(Arc<Scheduler<2>>),
}
pub fn handle(x: u64) -> Handle {
    if x == 4 {
        Handle::A(Arc::new(Scheduler([x; 4], String::new(), Vec::new())))
    } else {
        Handle::B(Arc::new(Scheduler([x; 4], x.to_string(), Vec::new())))
    }
}
pub struct Entry([u64; 4]);
impl Drop for Entry {
    #[inline(never)]
    fn drop(&mut self) {
        std::hint::black_box(&self.0);
        if self.0[0] == 9 {
            panic!()
        }
    }
}
#[repr(C)]
pub struct Sleep {
    handle: Handle,
    entry: Entry,
    deadline: Instant,
    more: [u64; 6],
}
const _: () = assert!(size_of::<Sleep>() == 0x70);

pub struct Timeout<F> {
    value: F,
    delay: Sleep,
}
#[inline(never)]
fn checked(x: u64) -> u64 {
    if x == 77 {
        panic!()
    }
    x * 3
}
pub fn timeout<F: Future>(d: Duration, value: F) -> Timeout<F> {
    let delay = Sleep { handle: handle(d.as_secs()), entry: Entry([checked(d.as_secs()); 4]), deadline: Instant::now(), more: [d.as_secs(); 6] };
    Timeout { value, delay }
}
impl<F: Future> Future for Timeout<F> {
    type Output = Option<F::Output>;
    fn poll(self: Pin<&mut Self>, c: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: `value` is not moved out of the pinned structure.
        let s = unsafe { self.get_unchecked_mut() };
        if let Poll::Ready(x) = unsafe { Pin::new_unchecked(&mut s.value) }.poll(c) {
            return Poll::Ready(Some(x));
        }
        s.delay.entry.0[2] += 1;
        if s.delay.entry.0[2] == 5 { Poll::Ready(None) } else { Poll::Pending }
    }
}
