// Test doubles check only arguments, call order and the successful path.
use std::cell::Cell;
thread_local!(static STEP: Cell<usize> = const { Cell::new(0) });

fn step(n: usize) {
    STEP.with(|s| assert_eq!(s.replace(n + 1), n));
}

unsafe fn describe(order: &Order, context: usize) -> [Slot<u64>; 15] {
    step(0);
    assert_eq!(context, 9);
    assert_eq!(order.millis, 86_400_999);
    [Slot::new(77); 15]
}

unsafe fn release(_: &mut Event) {
    step(5);
}

unsafe fn enqueue(_: &mut [usize; 3], Key(id, due, user): Key) {
    step(1);
    assert_eq!(
        (id, due.0, due.1, due.2, user),
        (u64::MAX, 7, 8, 9, [17; 20])
    );
}

unsafe fn lookup(users: &mut [usize; 5], user: User) -> Entry {
    step(2);
    assert_eq!(user, [17; 20]);
    users[0] = 111;
    Entry(users.as_mut_ptr(), [Slot::uninit(); 7])
}

unsafe fn resolve(entry: &mut Entry) -> *mut usize {
    step(3);
    entry.0
}

unsafe fn insert(map: &mut usize, id: u64, order: &Order) -> Slot<Order> {
    step(4);
    assert_eq!((*map, id, order.params), (111, u64::MAX, [1, 2, 3, 4, 5]));
    assert_eq!((order.filled, order.other, order.counter), (0, 0, 1));
    assert_eq!(
        (order.due.0, order.due.1, order.due.2, order.user),
        (7, 8, 9, [17; 20])
    );
    Slot::uninit()
}

#[test]
fn append_and_handoff() {
    assert_eq!(size_of::<Order>(), 104);
    assert_eq!(size_of::<Key>(), 40);
    assert_eq!(size_of::<Event>(), if cfg!(wide) { 712 } else { 696 });
    for capacity in [0, 1] {
        STEP.with(|s| s.set(0));
        let mut events = Vec::with_capacity(capacity);
        let date = (1970 << 13) | (2 << 4);
        let time = Time(date, 0, 999_999_999);
        start(
            &mut Tracker([0; 3], [0; 5]),
            Request {
                params: [1, 2, 3, 4, 5],
                context: 9,
                events: &mut events,
                id: u64::MAX,
                time,
                due: Time(7, 8, 9),
                user: [17; 20],
            },
        );
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(
            (ev.tag, ev.status, ev.id, ev.user),
            (4, 1 << 63, u64::MAX, [17; 20])
        );
        assert_eq!(ev.time, unsafe {
            std::mem::transmute::<Time, [u8; 12]>(time)
        });
        assert_eq!(unsafe { ev.detail[14].assume_init() }, 77);
        drop(events);
        step(6);
    }
}

#[path = "../../../../src/node115-packed-millis/lib.rs"]
mod reference;

#[test]
fn calendar() {
    let mut count = 0;
    for y in -262144i32..262144 {
        let date = ((y as u32) << 13) | (1 << 4);
        for (sec, ns) in [
            (0, 0),
            (86399, 999999),
            (86399, 1000000),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(
                millis(Time(date, sec, ns)),
                reference::convert(date, sec, ns).clamped
            );
            count += 1;
        }
    }
    println!("{count} signed-year and fractional controls");
}
