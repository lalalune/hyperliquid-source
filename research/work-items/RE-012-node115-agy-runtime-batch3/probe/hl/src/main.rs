use std::hint::black_box;
#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
#[no_mangle] #[inline(never)] pub fn opaque(p: *const u8) { if black_box(p as usize) == 1 { panic!() } }
#[no_mangle] #[inline(never)] pub fn release(p: *mut u8, kind: u32) { if black_box((p as usize, kind)).0 == 1 { panic!() } }
fn main() {
    black_box([node::channel::f0, node::channel::f1, node::channel::f2, node::channel::f3, node::channel::f4, node::channel::f5, node::channel::f6, node::channel::f7, node::channel::f8, node::channel::f9]);
    black_box(node::senders::more as *const ());
    black_box((node::users::a as *const (), node::users::a2 as *const (), node::users::b as *const (), node::users::b2 as *const ()));
    black_box(base::other_spawn as *const ());
    black_box(node::node::node_disabler as *const ());
    black_box(node::node::other_drops as *const ());
    black_box(node::node::other_locks as *const ());
    black_box(node::node::other_delays as *const ());
}

#[cfg(test)]
mod tests {
    use node::channel::delayed;
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    #[test]
    fn delayed_channel_immediate_delivery_and_metadata() {
        let (tx, mut rx) = delayed::<u64>("unit_test", true);
        assert_eq!(tx.immediate.label, "unit_test");
        assert_eq!(tx.immediate.limit, 5000);
        assert_eq!(tx.delayed.label, "unit_test");
        assert_eq!(tx.delayed.limit, 5000);
        assert_eq!(rx.label, "unit_test");
        tx.immediate.send(42).expect("immediate send");
        let waker = Waker::noop();
        let mut cx = Context::from_waker(&waker);
        let fut = pin!(rx.recv());
        assert_eq!(fut.poll(&mut cx), Poll::Ready(Some(42)));
    }

    #[test]
    fn delayed_channel_forwarder_owns_delayed_rx_and_closes_on_drop() {
        let (tx, mut rx) = delayed::<u64>("unit_named", true);
        let now = base::time::now();
        assert!(tx.delayed.send((now, 99)).is_err());
        tx.immediate.send(7).expect("immediate send");
        let waker = Waker::noop();
        let mut cx = Context::from_waker(&waker);
        assert_eq!(pin!(rx.recv()).poll(&mut cx), Poll::Ready(Some(7)));
        drop(rx);
        assert!(tx.immediate.send(8).is_err());
    }
}
