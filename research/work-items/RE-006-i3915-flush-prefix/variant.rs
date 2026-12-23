mod payload {
    use super::*;
    // MIT, RE-006 #3915. These owners release only the active payload.
    // All other fields are trivially droppable. The wrappers suppress
    // automatic field cleanup and their Drop implementations never move out.
    #[repr(transparent)]
    pub struct OwnedDetailed(pub(super) ManuallyDrop<Detailed>);
    impl Drop for OwnedDetailed {
        #[inline(never)]
        fn drop(&mut self) {
            // SAFETY: exactly one initialized variant, uniquely owned.
            unsafe {
                match &mut *self.0 {
                    Detailed::Shift(_, x) => std::ptr::drop_in_place(x),
                    Detailed::Plain(x, _) => std::ptr::drop_in_place(x),
                    Detailed::None => (),
                }
            }
        }
    }
}
use payload::*;
#[repr(transparent)]
pub struct OwnedEvent(ManuallyDrop<Event>);
impl Drop for OwnedEvent {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: as above. Other and Last carry only u64.
        unsafe {
            match &mut *self.0 {
                Event::Created(x) => std::ptr::drop_in_place(x),
                Event::Question(x, _) => std::ptr::drop_in_place(x),
                _ => (),
            }
        }
    }
}
#[cfg(test)]
mod variants {
    use super::*;
    use std::cell::Cell;
    thread_local! { static COUNTS: Cell<[usize; 3]> = const { Cell::new([0; 3]) }; }
    fn observed(index: usize) {
        COUNTS.with(|c| {
            let mut a = c.get();
            a[index] += 1;
            c.set(a);
        });
    }
    impl Drop for Node {
        fn drop(&mut self) {
            observed(0);
        }
    }
    impl Drop for Details {
        fn drop(&mut self) {
            observed(1);
        }
    }
    impl Drop for Row7 {
        fn drop(&mut self) {
            observed(2);
        }
    }

    #[test]
    fn active_payloads() {
        let node = || Node("a".into(), "b".into(), vec![], "c".into(), [0; 9]);
        let rows = || Storage(0, MaybeUninit::uninit(), MaybeUninit::uninit());
        for (x, count) in [
            (Detailed::None, 0),
            (Detailed::Shift(u64::MAX, Shifted(node(), rows())), 1),
            (Detailed::Plain(Payload(node(), rows()), [0; 13]), 1),
        ] {
            drop(Incoming::Nested(OwnedDetailed(ManuallyDrop::new(x))));
            assert_eq!(COUNTS.replace([0; 3]), [count, 0, 0]);
        }
        let text = Details("a".into(), 0, "b".into(), 1, "c".into(), "d".into(), [0; 5]);
        let row = Row7(
            "x".into(),
            "y".into(),
            1,
            BTreeSet::from([1, 2]),
            BTreeSet::from([3]),
        );
        for (x, counts) in [
            (Event::Created(text), [0, 1, 0]),
            (Event::Other(1), [0; 3]),
            (Event::Question(row, 2), [0, 0, 1]),
            (Event::Last(u64::MAX), [0; 3]),
        ] {
            drop(Incoming::Event(OwnedEvent(ManuallyDrop::new(x))));
            assert_eq!(COUNTS.replace([0; 3]), counts);
        }
    }
}
