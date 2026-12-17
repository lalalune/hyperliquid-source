// MIT. Synthetic owned maps; no captured code executes.
#[cfg(test)]
mod tree_callee_checks {
    use super::*;
    fn key(i: usize) -> [u8; 32] {
        let mut k = [0; 32];
        k[24..].copy_from_slice(&(i as u64).to_be_bytes());
        k
    }
    #[test]
    fn cursor_front_back_clone_and_exhaustion() {
        let mut comparisons = 0;
        for size in [0, 1, 2, 10, 11, 12, 13, 63, 64, 65, 127, 255, 1024, 4096] {
            for reverse in [false, true] {
                for remove in [false, true] {
                    let mut map = BTreeMap::new();
                    for j in 0..size {
                        let i = if reverse { size - 1 - j } else { j };
                        let mut signer = [0; 20];
                        signer[12..].copy_from_slice(&(i as u64).to_be_bytes());
                        map.insert(key(i), Validator { head: [i as u64; 4], signer: Address(signer), tail: [i as u32; 5] });
                    }
                    if remove { for i in (0..size).step_by(3) { map.remove(&key(i)); } }
                    for schedule in 0..4 {
                        let mut expected: VecDeque<_> = (0..size).filter(|i| !remove || i % 3 != 0).collect();
                        let mut cursor = map.iter();
                        let mut step = 0;
                        while !expected.is_empty() {
                            assert_eq!(cursor.len(), expected.len());
                            let from_back = match schedule { 0 => false, 1 => true, 2 => step % 2 == 0, _ => step % 7 < 3 };
                            let i = if from_back { expected.pop_back().unwrap() } else { expected.pop_front().unwrap() };
                            let (k, value) = if from_back { cursor.next_back().unwrap() } else { tree_step(&mut cursor).unwrap() };
                            assert_eq!(*k, key(i));
                            assert_eq!(value.head, [i as u64; 4]);
                            assert_eq!(value.tail, [i as u32; 5]);
                            let (owned_key, owned_value) = map.get_key_value(&key(i)).unwrap();
                            assert!(std::ptr::eq(k, owned_key) && std::ptr::eq(value, owned_value));
                            if step % 31 == 0 {
                                let mut clone = cursor.clone();
                                match expected.front() {
                                    Some(i) => assert_eq!(*tree_step(&mut clone).unwrap().0, key(*i)),
                                    None => assert!(tree_step(&mut clone).is_none()),
                                }
                                assert_eq!(cursor.len(), expected.len());
                            }
                            step += 1;
                            comparisons += 1;
                        }
                        for _ in 0..3 {
                            assert!(tree_step(&mut cursor).is_none());
                            assert!(cursor.next_back().is_none());
                            assert_eq!(cursor.len(), 0);
                        }
                    }
                }
            }
        }
        println!("tree pointer/value comparisons={comparisons}; 224 schedules; clone and fused exhaustion checked");
    }
}
