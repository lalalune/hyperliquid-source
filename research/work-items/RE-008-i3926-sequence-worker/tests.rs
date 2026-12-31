use std::task::{Context, Poll, Waker};
thread_local! { static LATE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
fn receive_clock() -> NaiveDateTime {
    if LATE.get() {
        NaiveDateTime::MAX
    } else {
        chrono::DateTime::UNIX_EPOCH.naive_utc()
    }
}
fn channel<T>() -> (Output<T>, mpsc::UnboundedReceiver<T>) {
    let (end, rx) = mpsc::unbounded_channel();
    (
        Output {
            end,
            count: Arc::new(AtomicU64::new(0)),
            extra: [0; 3],
        },
        rx,
    )
}
#[test]
fn worker() {
    for mask in 0..8 {
        LATE.set(mask & 4 != 0);
        let (tx, end) = mpsc::unbounded_channel();
        let counter = Arc::new(AtomicU64::new(3));
        let rx = Input {
            end,
            counter: counter.clone(),
            extra: [0; 2],
        };
        let net = Arc::new(Network::default());
        let (plain, mut first) = channel();
        let (delayed, mut second) = channel();
        if mask & 1 != 0 {
            first.close()
        }
        if mask & 2 != 0 {
            second.close()
        }
        let a = plain.count.clone();
        let b = delayed.count.clone();
        let mut task = forward(
            rx,
            net.clone(),
            Pair {
                numbered: channel().0,
                plain,
            },
            (delayed, channel().0),
            u64::MAX - 1,
        );
        let mut cx = Context::from_waker(Waker::noop());
        assert!(task.as_mut().poll(&mut cx).is_pending());
        for x in 1..=3 {
            tx.send(vec![x]).unwrap();
            assert!(task.as_mut().poll(&mut cx).is_pending());
            assert_eq!(counter.load(Ordering::Relaxed), 3 - u64::from(x));
            assert_eq!(
                net.entries.lock().get(&key_map::Key(label(&[x]))).copied(),
                Some(if x == 1 { u64::MAX - 1 } else { u64::MAX })
            );
            let left = first.try_recv().ok().map(|f| match f {
                Frame::Plain(v) => v,
                _ => panic!(),
            });
            let right = second.try_recv().ok();
            assert_eq!(left.is_some(), mask & 1 == 0);
            assert_eq!(right.is_some(), mask & 2 == 0);
            if let Some(v) = &left {
                assert_eq!(v.as_slice(), [x]);
            }
            if let Some(t) = right {
                assert_eq!(t.bytes.as_slice(), [x]);
                if let Some(v) = left {
                    assert!(Arc::ptr_eq(&v, &t.bytes));
                }
                let expect = if mask & 4 == 0 {
                    chrono::DateTime::UNIX_EPOCH.naive_utc() + Duration::milliseconds(70)
                } else {
                    NaiveDateTime::MAX
                };
                assert_eq!(t.stamp, expect);
            }
        }
        drop(tx);
        assert_eq!(task.as_mut().poll(&mut cx), Poll::Ready(()));
        assert_eq!(Arc::strong_count(&net), 1);
        assert_eq!(a.load(Ordering::Relaxed), if mask & 1 == 0 { 3 } else { 0 });
        assert_eq!(b.load(Ordering::Relaxed), if mask & 2 == 0 { 3 } else { 0 });
    }
}
#[test]
fn capacity_and_duplicate() {
    use key_map::Key;
    assert_eq!(std::mem::offset_of!(Network, profile), 40);
    assert_eq!(std::mem::offset_of!(Network, trace), 72);
    assert_eq!(std::mem::offset_of!(Network, sample), 752);
    let net = Arc::new(Network::default());
    let (tx, end) = mpsc::unbounded_channel();
    let rx = Input {
        end,
        counter: Arc::new(AtomicU64::new(5)),
        extra: [0; 2],
    };
    let (plain, mut first) = channel();
    let (delayed, mut second) = channel();
    let mut task = forward(
        rx,
        net.clone(),
        Pair {
            numbered: channel().0,
            plain,
        },
        (delayed, channel().0),
        41,
    );
    let mut cx = Context::from_waker(Waker::noop());
    let mut send = |x: u8| {
        tx.send(vec![x]).unwrap();
        assert!(task.as_mut().poll(&mut cx).is_pending());
        let Frame::Plain(v) = first.try_recv().unwrap() else {
            panic!()
        };
        assert_eq!(v.as_slice(), [x]);
        assert!(Arc::ptr_eq(&v, &second.try_recv().unwrap().bytes));
    };
    let a = Key(label(&[1]));
    let b = Key(label(&[2]));
    let c = Key(label(&[3]));
    {
        let mut map = net.entries.lock();
        map.reserve(1_000_000);
        for n in 0u64..999_998 {
            let mut key = [0u8; 32];
            key[..8].copy_from_slice(&n.to_le_bytes());
            map.insert(Key(key), n);
        }
        map.insert(a, 7);
        assert_eq!(map.len(), 999_999);
    }
    send(1);
    assert_eq!(net.entries.lock()[&a], 41);
    send(2);
    assert_eq!(net.entries.lock().len(), 1_000_000);
    send(2);
    send(3);
    {
        let mut map = net.entries.lock();
        assert_eq!(map[&b], 42);
        assert!(!map.contains_key(&c));
        assert_eq!(map.remove(&a), Some(41));
    }
    send(3);
    assert_eq!(net.entries.lock()[&c], 45);
}
