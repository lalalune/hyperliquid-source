//! RE-006 #3915. Linked order cancellation on failed replacement.
//! Only the two loops are first-party comparison candidates.
#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[repr(C)]
pub struct Order {
    prefix: [u64; 6],
    children: Vec<u64>,
    links: [u64; 2],
    builders: BuilderInfo,
}
type User = [u8; 20];

// The two out-of-line adapters expose the observed calling conventions
// to a test receiver. Tree traversal and removal are outside these loops.
pub struct Receiver<'a>(pub &'a mut dyn Book);
pub trait Book {
    fn cancel(&mut self, user: &User, oid: u64, context: usize, journal: usize, reason: u8);
}

#[no_mangle]
#[inline(never)]
pub fn cancel_ref(
    book: &mut Receiver,
    user: &User,
    oid: u64,
    ctx: usize,
    events: usize,
    reason: u8,
) {
    book.0.cancel(user, oid, ctx, events, reason)
}
#[no_mangle]
#[inline(never)]
pub fn cancel_owned(
    book: &mut Receiver,
    user: User,
    oid: u64,
    ctx: usize,
    events: usize,
    reason: u8,
) {
    book.0.cancel(&user, oid, ctx, events, reason)
}
#[no_mangle]
pub fn cancel_children_ref(
    book: &mut Receiver,
    user: &User,
    _key: usize,
    order: Order,
    ctx: usize,
    events: usize,
) {
    for child in order.children {
        cancel_ref(book, user, child, ctx, events, 2)
    }
}
#[no_mangle]
pub fn cancel_children_owned(
    book: &mut Receiver,
    user: User,
    _key: usize,
    order: Order,
    ctx: usize,
    events: usize,
) {
    for child in order.children {
        cancel_owned(book, user, child, ctx, events, 2)
    }
}

type BuilderInfo = Option<(Vec<[u64; 4]>, [u8; 20], u64)>;
// Keep the drop glue addressable so its unwind ABI takes a pointer.
#[no_mangle]
pub fn builder_drop() -> unsafe fn(*mut BuilderInfo) {
    std::ptr::drop_in_place
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    #[derive(Default)]
    struct Trace {
        calls: Vec<(User, u64, usize, usize, u8)>,
        stop_after: Option<usize>,
    }

    impl Book for Trace {
        fn cancel(&mut self, user: &User, oid: u64, context: usize, journal: usize, reason: u8) {
            self.calls.push((*user, oid, context, journal, reason));
            if Some(self.calls.len()) == self.stop_after {
                panic!("interrupted cancel");
            }
        }
    }

    fn order(ids: &[u64]) -> Order {
        let mut children = Vec::with_capacity(ids.len() + 1);
        children.extend_from_slice(ids);
        let mut rows = Vec::with_capacity(2);
        rows.push([7; 4]);
        Order {
            prefix: [0; 6],
            children,
            links: [0; 2],
            builders: Some((rows, [0; 20], 3)),
        }
    }

    fn run(owned: bool, trace: &mut Trace, order: Order) {
        let user = std::array::from_fn(|i| i as u8);
        let mut book = Receiver(trace);
        if owned {
            cancel_children_owned(&mut book, user, 999, order, 123, 456);
        } else {
            cancel_children_ref(&mut book, &user, 999, order, 123, 456);
        }
    }

    #[test]
    fn layout() {
        assert_eq!(std::mem::offset_of!(Order, children), 0x30);
        assert_eq!(std::mem::offset_of!(Order, builders), 0x58);
        assert_eq!(std::mem::size_of::<[u64; 4]>(), 32);
    }

    #[test]
    fn both_pass_every_id_in_order_with_reason_two() {
        let user = std::array::from_fn(|i| i as u8);
        for owned in [false, true] {
            for ids in [&[][..], &[0x1111, 0x2222], &[0, u64::MAX, 0]] {
                let mut trace = Trace::default();
                run(owned, &mut trace, order(ids));
                assert_eq!(
                    trace.calls,
                    ids.iter()
                        .map(|&id| (user, id, 123, 456, 2))
                        .collect::<Vec<_>>()
                );
            }
            let mut empty = order(&[]);
            empty.children = Vec::new();
            empty.builders = None;
            let mut trace = Trace::default();
            run(owned, &mut trace, empty);
            assert!(trace.calls.is_empty());
        }
    }

    #[test]
    fn unwind_stops_the_walk() {
        for owned in [false, true] {
            let mut trace = Trace {
                stop_after: Some(2),
                ..Trace::default()
            };
            let result = catch_unwind(AssertUnwindSafe(|| {
                run(owned, &mut trace, order(&[7, 8, 9]))
            }));
            assert!(result.is_err());
            assert_eq!(trace.calls.iter().map(|x| x.1).collect::<Vec<_>>(), [7, 8]);
        }
    }
}
