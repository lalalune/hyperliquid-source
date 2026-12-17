//! Model of the future that waits for the first of three connections in node #115. MIT.
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

/// One step of a connection: 184 bytes, with a leading tag that has two values.
#[repr(C)]
pub struct Event { pub tag: Tag, pub rest: [u64; 22] }
#[repr(u32)]
pub enum Tag { First, Second }

/// The state machine that reads one connection, 448 bytes.
pub struct Connection { state: [u64; 56] }
impl Future for Connection {
    type Output = Event;
    #[inline(never)]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Event> {
        // Stand-in: the real state machine is a separate #115 function.
        self.state[0] = self.state[0].wrapping_add(1);
        match self.state[0] % 3 {
            0 => Poll::Pending,
            n => {
                cx.waker().wake_by_ref();
                let tag = if n == 1 { Tag::First } else { Tag::Second };
                Poll::Ready(Event { tag, rest: std::hint::black_box([self.state[1]; 22]) })
            }
        }
    }
}
pub enum Step { A(Event), B(Event), C(Event), Closed }
pub async fn next(a: Connection, b: Connection, c: Connection, out: fn(Step)) {
    let s = tokio::select! {
        e = a => Step::A(e),
        e = b => Step::B(e),
        e = c => Step::C(e),
    };
    out(s)
}
fn show(step: Step) {
    std::hint::black_box(&step);
}
fn main() {
    let open = || Connection { state: std::hint::black_box([0; 56]) };
    let mut task = Box::pin(next(open(), open(), open(), show));
    let mut cx = Context::from_waker(std::task::Waker::noop());
    while task.as_mut().poll(&mut cx).is_pending() {}
}
