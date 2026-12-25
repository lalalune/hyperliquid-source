use node115_claim_rewards::LedgerBackend;
use std::cell::RefCell;

fn main() {
    for len in 0..=4 {
        for incoming in 0..=6 {
            for due in [false, true] {
                for mut seq in 0..125 {
                    let mut b = LedgerBackend::prepare("test".into(), |_| Ok::<_, ()>(()), || 2.);
                    let mut pending = Vec::with_capacity(4);
                    pending.extend(0..len);
                    b.buffer = Some((pending, false, 17));
                    let trace = RefCell::new(Vec::new());
                    b.submit::<&str>(
                        [7; 12],
                        &(10..10 + incoming).collect::<Vec<_>>(),
                        |_, _| unreachable!(),
                        |fd, bytes| {
                            assert_eq!(*fd, 17);
                            trace.borrow_mut().push(bytes.to_vec());
                            let op = seq % 5;
                            seq /= 5;
                            match op {
                                0 => Ok(bytes.len()),
                                1 => Ok(1),
                                2 => Ok(0),
                                3 => Err(4),
                                _ => Err(5),
                            }
                        },
                        |interval, last, sample| {
                            assert_eq!((interval, *last, sample), (2., None, [7; 12]));
                            trace.borrow_mut().push(vec![]);
                            due
                        },
                    );
                    let (left, flag, _) = b.buffer.unwrap();
                    assert!(!flag);
                    println!("{:?} {left:?}", trace.into_inner());
                }
            }
        }
    }
}
