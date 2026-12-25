#[test]
fn missing_with_owned_reason() {
    use std::mem::{align_of, size_of};
    assert_eq!((size_of::<Failure>(), align_of::<Failure>()), (112, 16));
    assert_eq!(size_of::<Result<Removed, Failure>>(), 128);
    let mut state = State {
        prefix: [0; 3],
        triggers: L1Map::Small(Default::default()),
        running: L1Map::Small(Default::default()),
    };
    let mut events = Vec::new();
    let ctx = context();
    for id in [0, u64::MAX] {
        let user = [0xa5; 20];
        assert!(matches!(both(&mut state, user, id), Err(Failure::E212)));
        for reason in [
            Reason::Empty,
            Reason::Cancel,
            Reason::Text(String::new()),
            Reason::Text(String::from("owned")),
        ] {
            signal(&mut state, &user, id, reason, &ctx, &mut events);
            assert_eq!((events.len(), events.capacity()), (0, 0));
        }
    }
}

#[test]
fn recursive_storage() {
    use std::mem::{ManuallyDrop, size_of};
    assert_eq!(size_of::<Prefix>(), 168);
    assert_eq!(size_of::<payload::Node>(), 168);
    let mut children = Vec::new();
    for n in [0, 1, 3, 10] {
        children = (0..n)
            .map(|i| {
                ManuallyDrop::new(Prefix(
                    i.to_string(),
                    String::new(),
                    Nested(std::mem::take(&mut children)),
                    n.to_string(),
                    [0; 9],
                ))
            })
            .collect();
    }
    drop(Nested(children));
}
