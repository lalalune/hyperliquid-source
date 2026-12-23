use node115_claim_rewards::*;

fn record(n: u8) -> ClaimEvent {
    EventState {
        tag: 0,
        word_08: 0,
        word_28: 0,
        bytes_60: [0; 12],
        mode_170a: 0,
    }
    .record(
        [n; 20],
        (0, n as u64),
        &[Metadata {
            decimals: 0,
            width: 0,
        }],
        &LabelContext {
            before_tokens: [0; 3],
            tokens: vec![],
            after_tokens: [0; 3],
            book: (),
        },
        |_, _, _, _| unreachable!(),
        |_, _| Ok::<_, ()>(None),
    )
    .unwrap()
}

#[test]
fn writer_matrix() {
    use std::cell::RefCell;
    let event = record(1);
    for mask in 0..128 {
        for len in [0, 127, 128, 129, 1024] {
            let bit = |n: u32| mask & (1 << n) != 0;
            let slot = |n| WriterSlot {
                backend: n,
                period: n as u32,
                flags: [n, n + 1],
            };
            let mut w = ImmediateWriter {
                slot: bit(0).then(|| slot(1)),
                last: [0; 12],
                post_enabled: bit(4),
            };
            let trace = RefCell::new(String::new());
            let log = |ch| trace.borrow_mut().push(ch);
            let sent = w.write(
                [9; 12],
                &event,
                |w, t| {
                    assert_eq!(t, [9; 12]);
                    log('s');
                    if bit(6) {
                        w.slot = None;
                    }
                    bit(1).then(|| slot(2))
                },
                |e, b| {
                    assert!(std::ptr::eq(e, &event));
                    assert_eq!(b.capacity(), 128);
                    log('e');
                    b.resize(len, 42);
                    if bit(2) { Err(()) } else { Ok(()) }
                },
                |slot, t, b| {
                    assert_eq!(t, [9; 12]);
                    assert_eq!(b.len(), len + 1);
                    assert_eq!(&b[..len], vec![42; len]);
                    assert_eq!(b[len], 10);
                    log(if slot.as_ref().unwrap().backend == 2 {
                        'B'
                    } else {
                        'A'
                    });
                    if bit(3) {
                        *slot = None;
                    }
                },
                || {
                    log('g');
                    bit(5)
                },
                |b| log(if *b == 2 { 'b' } else { 'a' }),
            );
            let id = w.slot.map_or(0, |s| {
                assert_eq!(s.period, s.backend as u32);
                assert_eq!(s.flags, [s.backend, s.backend + 1]);
                s.backend
            });
            assert!(w.last == [0; 12] || w.last == [9; 12]);
            assert_eq!(sent, bit(0) && !bit(6) && !bit(2));
            assert_eq!(w.last[0] == 9, bit(0) && !bit(6));
            println!(
                "case {mask} {len} {} {id} {} {}",
                trace.into_inner(),
                w.last[0],
                sent as u8
            );
        }
    }
}
