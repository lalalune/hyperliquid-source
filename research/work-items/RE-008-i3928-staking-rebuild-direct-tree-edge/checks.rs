// MIT. Exercise the caller's actual Iter::Large arm, not the unused wrapper.
#[cfg(test)]
mod direct_edge_tests {
    use super::*;
    #[test]
    fn direct_arm_keeps_forward_order_and_payload_identity() {
        let mut checks = 0;
        for size in [0, 1, 2, 10, 11, 12, 13, 31, 32, 63, 64, 65, 255, 1024] {
            for reverse in [false, true] {
                for remove in [false, true] {
                    let mut map = BTreeMap::new();
                    for j in 0..size {
                        let i = if reverse { size - 1 - j } else { j };
                        map.insert(i as u64, [i as u64, !(i as u64)]);
                    }
                    if remove {
                        for i in (0..size).step_by(3) { map.remove(&(i as u64)); }
                    }
                    let mut cursor = Iter::Large(map.iter());
                    for i in (0..size).filter(|i| !remove || i % 3 != 0) {
                        let (key, value) = cursor.next().unwrap();
                        assert_eq!(*key, i as u64);
                        assert_eq!(*value, [i as u64, !(i as u64)]);
                        let (owned_key, owned_value) = map.get_key_value(&(i as u64)).unwrap();
                        assert!(std::ptr::eq(key, owned_key));
                        assert!(std::ptr::eq(value, owned_value));
                        checks += 1;
                    }
                    for _ in 0..4 { assert!(cursor.next().is_none()); }
                }
            }
        }
        println!("direct Iter::Large ordered key/value/pointer checks={checks}; 56 schedules");
    }
}
