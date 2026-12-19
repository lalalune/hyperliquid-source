
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sequence_of_pairs() {
        assert_eq!(std::mem::size_of::<(u64, V200)>(), 208);
        let mut ring = VecDeque::with_capacity(2);
        ring.push_back((0u64, 0u64));
        ring.push_back((1, 127));
        ring.pop_front();
        ring.push_back((2, 128));
        assert!(!ring.as_slices().1.is_empty());
        let tree = BTreeMap::from([(2, 128), (1, 127)]);
        for map in [L1Map::Small(ring), L1Map::Large(tree)] {
            let bytes = rmp_serde::to_vec_named(&map).unwrap();
            assert_eq!(bytes, [0x92, 0x92, 1, 127, 0x92, 2, 0xcc, 128]);
            assert_ne!(bytes[0], 0x82);
        }
        let empty = L1Map::<u64, V200>::Small(VecDeque::new());
        assert_eq!(rmp_serde::to_vec(&empty).unwrap(), [0x90]);
    }
}
