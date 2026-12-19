use std::cell::RefCell;

#[derive(Default)]
struct Trace {
    events: Vec<(usize, u64)>,
    created: Vec<usize>,
    stop: Option<usize>,
}

thread_local! {
    static LOG: RefCell<Trace> = RefCell::default();
}

fn apply(width: usize, field: *const (), _: &mut Node) -> ResultCode {
    // Pointers come only from the two typed Visit implementations above.
    let value = match width {
        1 => unsafe { *field.cast::<u8>() as u64 },
        8 => unsafe { *field.cast::<u64>() },
        _ => unreachable!(),
    };
    LOG.with_borrow_mut(|log| {
        let pos = log.events.len();
        log.events.push((width, value));
        if Some(pos) == log.stop {
            Err(Error::Unseen2)
        } else {
            Ok(())
        }
    })
}

fn init(width: usize, _: *const ()) -> Node {
    LOG.with_borrow_mut(|log| log.created.push(width));
    Node::Children(Vec::new())
}

fn slots(n: usize) -> Node {
    Node::Children((0..n).map(|_| None).collect())
}

#[test]
fn byte_order_length_and_reuse() {
    let data = std::array::from_fn(|i| (i ^ (i >> 8)) as u8);
    let mut out = slots(2);
    for first in [true, false] {
        assert_eq!(bytes(&data, &mut out), Ok(()));
        let trace = LOG.take();
        assert_eq!(trace.created, if first { vec![1, 8] } else { vec![] });
        let expected = data
            .iter()
            .map(|&x| (1, x as u64))
            .chain([(8, 2048)])
            .collect::<Vec<_>>();
        assert_eq!(trace.events, expected);
    }
}

#[test]
fn count_and_early_exit() {
    for n in [0, 1, 3] {
        assert_eq!(bytes(&[0; 2048], &mut slots(n)), Err(Error::ChildCount));
        assert!(LOG.take().events.is_empty());
    }
    for stop in [0, 2047, 2048] {
        LOG.with_borrow_mut(|log| log.stop = Some(stop));
        assert_eq!(bytes(&[255; 2048], &mut slots(2)), Err(Error::Unseen2));
        let trace = LOG.take();
        assert_eq!(trace.events.len(), stop + 1);
        assert_eq!(trace.created.len(), if stop == 2048 { 2 } else { 1 });
    }
}
