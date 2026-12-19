#[test]
fn drop_event_tree_and_ring() {
    use std::collections::{BTreeMap, VecDeque};

    for n in [0, 1, 11, 12, 256] {
        let mut map = BTreeMap::new();
        let mut ring = VecDeque::new();
        for i in 0..n {
            let k = [i as u8; 20];
            let v = vec![i as u64; i % 5];
            assert!(map.insert(k, v.clone()).is_none());
            ring.push_back(payload::Item(k, v));
        }
        assert_eq!(map.len(), n);
        assert_eq!(ring.len(), n);
        drop(Event::Map(payload::Store::Map(map)));
        drop(Event::Map(payload::Store::Queue(ring)));
    }
}

#[test]
fn reserve_boundaries() {
    fn exercise<T: Copy>(element: T) {
        let mut rows = vec![element];
        rows.reserve(8);
        assert!(rows.capacity() >= 9);
        assert_eq!(rows.len(), 1);
        assert!(rows.try_reserve(usize::MAX).is_err());
        assert_eq!(rows.len(), 1);
    }
    exercise(());
    exercise(0u8);
    exercise(0u16);
    exercise([0u8; 20]);
    exercise([0u8; 2048]);
    let mut aligned = vec![Aligned([1; 64])];
    aligned.reserve(8);
    assert!(aligned.capacity() >= 9);
    assert_eq!((aligned.as_ptr() as usize) % 64, 0);
    assert_eq!(aligned[0].0, [1; 64]);
}
