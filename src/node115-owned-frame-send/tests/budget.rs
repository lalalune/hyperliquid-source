use node115_owned_frame_send::{Poll, TimedSender, lazy_timer};
use std::{
    borrow::Cow,
    cell::Cell,
    io::{self, Write},
    task::Poll as Task,
    time::Duration,
};

struct Stall<'a>(&'a Cell<Option<u8>>, Option<u8>);
impl Write for Stall<'_> {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        self.0.set(self.1);
        Err(io::ErrorKind::WouldBlock.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        unreachable!()
    }
}

#[test]
fn budget_matrix() {
    for initial in [None, Some(0), Some(1), Some(255)] {
        for current in [None, Some(0), Some(1), Some(2), Some(255)] {
            for expired in [false, true] {
                let budget = Cell::new(initial);
                let wakes = Cell::new(0);
                let seen = Cell::new(-2);
                let num = |n: Option<u8>| n.map_or(-1, i32::from);
                let mut sender = TimedSender::from_selected(Cow::Borrowed(b"X"), |_| {
                    lazy_timer(Duration::from_nanos(1), Duration::ZERO, |tick| {
                        assert_eq!(tick, 1);
                        seen.set(num(budget.get()));
                        || {
                            if expired {
                                Task::Ready(())
                            } else {
                                Task::Pending
                            }
                        }
                    })
                })
                .unwrap();
                let timeout =
                    match sender.poll_cooperative(&mut Stall(&budget, current), &budget, &|| {
                        wakes.set(wakes.get() + 1)
                    }) {
                        Ok(Poll::Pending) => false,
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => true,
                        r => panic!("{r:?}"),
                    };
                assert_eq!(sender.charged(), 6);
                assert_eq!(sender.is_released(), timeout);
                println!(
                    "matrix {} {} {} {} {} {} {}",
                    num(initial),
                    num(current),
                    expired as u8,
                    seen.get(),
                    num(budget.get()),
                    wakes.get(),
                    timeout as u8
                );
            }
        }
    }
}

#[test]
fn unwind_restores_both_kinds_of_guard() {
    for (initial, current) in [(1, 0), (2, 1)] {
        let budget = Cell::new(Some(initial));
        let mut sender =
            TimedSender::from_selected(Cow::Borrowed(b"x"), |_| || panic!("timer")).unwrap();
        let err = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            sender.poll_cooperative(
                &mut Stall(&budget, Some(current)),
                &budget,
                &|| unreachable!(),
            )
        }))
        .unwrap_err();
        assert_eq!(err.downcast_ref::<&str>(), Some(&"timer"));
        assert_eq!(budget.get(), Some(current));
    }
}
