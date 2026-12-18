#[unsafe(no_mangle)]
pub fn expose() {
    use std::collections::btree_map::IntoIter;
    std::hint::black_box((
        <IntoIter<User, u64> as Iterator>::next as *const (),
        <IntoIter<Token, UserTokenState> as Iterator>::next as *const (),
        core::ptr::drop_in_place::<std::io::Error> as *const (),
        core::ptr::drop_in_place::<rmp_serde::decode::Error> as *const (),
        core::ptr::drop_in_place::<FeeUserState> as *const (),
    ));
}

#[test]
fn byte_sequence() {
    use rmp_serde::decode::Error;
    use serde::de::value::SeqDeserializer;
    let read = |bytes: &[u8]| {
        FeeUserState::deserialize(SeqDeserializer::<_, Error>::new(bytes.iter().copied()))
    };
    let empty = read(&[]).unwrap();
    assert!(empty.F.is_none() && empty.r.is_none() && empty.l.is_none());
    assert!(matches!(empty.m.store, Store::Small(ref q) if q.is_empty()));
    assert!(matches!(empty.T.store, Store::Small(ref q) if q.is_empty()));
    for b in [0, 1, 127, 128, 255] {
        let message = read(&[b]).err().unwrap().to_string();
        assert!(message.contains("expected option"), "{message}");
    }
}

#[test]
fn map_diagnostic() {
    let e = rmp_serde::from_slice::<FeeUserState>(&[0x81, 0xa1, b'm', 0])
        .err()
        .unwrap()
        .to_string();
    assert!(e.contains("expected a map or a sequence of tuples"), "{e}");
}
