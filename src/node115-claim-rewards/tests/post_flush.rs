use node115_claim_rewards::LedgerBackend;

#[test]
fn post_preserves_only_unsent_bytes() {
    let mut b = LedgerBackend::prepare("ledger".into(), |_| Ok::<_, ()>(()), || 1.);
    b.buffer = Some((b"abcdef".to_vec(), false, 11));
    let mut writes = [Ok(2), Err(4), Ok(1), Err(5)].into_iter();
    let mut offered = Vec::new();
    b.post_flush::<&str>(
        |_, _| unreachable!(),
        |fd, bytes| {
            assert_eq!(*fd, 11);
            offered.push(bytes.to_vec());
            writes.next().unwrap()
        },
    );
    assert_eq!(offered, [b"abcdef".as_slice(), b"cdef", b"cdef", b"def"]);
    assert_eq!(b.buffer.as_ref().unwrap().0, b"def");
    b.post_flush::<&str>(|_, _| unreachable!(), |_, _| Ok(0));
    assert_eq!(b.buffer.as_ref().unwrap().0, b"def");
    b.post_flush::<&str>(|_, _| unreachable!(), |_, bytes| Ok(bytes.len()));
    assert_eq!(b.buffer.unwrap(), (vec![], false, 11));
    assert!(b.last_flush.is_none());
}

#[test]
fn empty_post_opens_once_without_writing() {
    let mut b = LedgerBackend::prepare("ledger".into(), |_| Ok::<_, ()>(()), || 1.);
    b.post_flush(|_, _| Ok::<_, &str>(11), |_, _| unreachable!());
    b.post_flush::<&str>(|_, _| unreachable!(), |_, _| unreachable!());
    assert_eq!(b.buffer.unwrap(), (vec![], false, 11));
}
