thread_local! { static CALLS: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) }; }

pub(super) fn hit(tag: u8) {
    CALLS.with_borrow_mut(|calls| calls.push(tag));
}

#[test]
fn decoded_guard_matrix() {
    let mut d = state::<false>();
    let mut t = state::<true>();
    let mut count = 0;
    for row in include_str!("matrix.tsv").lines() {
        let mut fields = row.split_whitespace();
        let router = fields.next().unwrap();
        let tag: u8 = fields.next().unwrap().parse().unwrap();
        let x: u64 = fields.next().unwrap().parse().unwrap();
        let reason: u16 = fields.next().unwrap().parse().unwrap();
        let input = nested(if tag == 61 {
            Action::CWithdraw([0, 1, 2, 3, x])
        } else {
            sample(tag)
        });
        // Choose a conflicting value for the other guard.
        d.mode = if tag == 75 { 3 } else { x as u8 };
        d.enabled = if tag == 75 { x as u8 } else { 0 };
        t.mode = d.mode;
        t.enabled = d.enabled;
        let reply = match router {
            "direct" => direct(&input, &USER, &mut d),
            "timed" => timed(&mut t, 0, tag, &input.inner, &USER),
            _ => unreachable!(),
        };
        let calls = CALLS.take();
        let trace = take();
        assert_eq!(trace.records, [(2, 1)], "{row}");
        assert_eq!(
            calls.as_slice(),
            if reason == 0 {
                std::slice::from_ref(&tag)
            } else {
                &[]
            },
            "{row}"
        );
        match (&reply, reason) {
            (Reply::Ok, 0)
            | (Reply::Err(Error::Mode), 0x91)
            | (Reply::Err(Error::Disabled), 0x92) => {}
            (Reply::Err(Error::Amount(n)), 0x154) => assert_eq!(*n, x),
            _ => panic!("reply mismatch {row}"),
        }
        if tag == 61 && reason == 0 {
            assert_eq!(trace.amounts, [x]);
        } else {
            assert!(trace.amounts.is_empty());
        }
        count += 1;
    }
    assert_eq!(count, 1548);
}
