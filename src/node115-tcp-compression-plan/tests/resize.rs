use node115_tcp_compression_plan::{Error, Plan, plan};
use std::cell::RefCell;

struct Buffer<'a>(u8, &'a RefCell<Vec<u8>>);
impl Drop for Buffer<'_> {
    fn drop(&mut self) {
        self.1.borrow_mut().push(self.0);
    }
}

#[test]
fn strict_shrink_transfers_the_selected_buffer() {
    let Plan::Compress(p) = plan(1025, 0).unwrap() else {
        unreachable!()
    };
    for (written, len, owner) in [(0, 4, 2), (1146, 1150, 2), (1147, 1151, 1), (1148, 1151, 1)] {
        let events = RefCell::new(vec![]);
        let (frame, buffer) = p
            .finish_buffer(
                0,
                written,
                Buffer(1, &events),
                |old, size| {
                    assert_eq!(size, len);
                    drop(old);
                    Some(Buffer(2, &events))
                },
                |n, size| {
                    assert_eq!((n, size), (1025, len));
                    events.borrow_mut().push(3);
                },
            )
            .unwrap();
        assert_eq!((frame.selected_len, buffer.0), (len, owner));
        drop(buffer);
        assert_eq!(
            *events.borrow(),
            if owner == 2 {
                vec![1, 3, 2]
            } else {
                vec![3, 1]
            }
        );
    }
}

#[test]
fn null_stops_before_report_and_wire_check() {
    let Plan::Compress(p) = plan(1 << 32, 0).unwrap() else {
        unreachable!()
    };
    let len = 1_u64 << 32;
    assert_eq!(
        p.finish_buffer(
            0,
            len - 4,
            (),
            |_, n| {
                assert_eq!(n, len);
                None
            },
            |_, _| panic!()
        ),
        Err(Error::ResizeFailed { requested: len })
    );
    for (tag, error) in [(1, Error::CodecFailure), (0, Error::PrefixOverflow)] {
        assert_eq!(
            p.finish_buffer(tag, u64::MAX, (), |_, _| panic!(), |_, _| panic!()),
            Err(error)
        );
    }
    let events = RefCell::new(vec![]);
    let result = p.finish_buffer(
        0,
        len - 4,
        Buffer(1, &events),
        |_, _| Some(Buffer(2, &events)),
        |_, _| events.borrow_mut().push(3),
    );
    assert!(matches!(result, Err(Error::WireLength)));
    assert_eq!(*events.borrow(), [1, 3, 2]);
}
