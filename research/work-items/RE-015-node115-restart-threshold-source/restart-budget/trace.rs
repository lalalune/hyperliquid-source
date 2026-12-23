#[path = "../../../../src/node115-restart-delay/src/budget.rs"]
mod budget;
use std::{
    cell::Cell,
    task::{Context, Poll, Waker},
};

fn main() {
    let encode = |x: Option<u8>| x.map_or(256, u16::from);
    for start in 0..=256u16 {
        for pending in [false, true] {
            let b = Cell::new(start.try_into().ok());
            let before = Cell::new(257);
            let mut deferred = false;
            let mut cx = Context::from_waker(Waker::noop());
            let out = budget::poll_join::<(), ()>(
                &b,
                &mut cx,
                |_| deferred = true,
                |_| {
                    before.set(encode(b.get()));
                    if pending {
                        Poll::Pending
                    } else {
                        Poll::Ready(Ok(None))
                    }
                },
            );
            println!(
                "{} {} {} {} {} {}",
                start,
                pending as u8,
                deferred as u8,
                before.get(),
                encode(b.get()),
                out.is_pending() as u8
            );
        }
    }
}
