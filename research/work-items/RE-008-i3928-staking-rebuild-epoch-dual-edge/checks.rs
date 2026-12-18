// MIT. Only the newly compiled Rust probe is executed.
#[cfg(test)]
mod closure_checks {
    use super::*;
    fn ring<T>(values: Vec<T>, spare: usize, head: usize, mut filler: impl FnMut() -> T) -> VecDeque<T> {
        let cap = values.len() + spare;
        let mut rows = VecDeque::with_capacity(cap);
        for _ in 0..cap { rows.push_back(filler()); }
        for _ in 0..head { rows.pop_front(); rows.push_back(filler()); }
        rows.truncate(values.len());
        for (dst, value) in rows.iter_mut().zip(values) { *dst = value; }
        rows
    }
    #[test]
    fn exact_duplicate_position_and_missing_gap() {
        let alphabet = [0, 1u64 << 63, u64::MAX];
        let queries = [0, 1, (1u64<<63)-1, 1u64<<63, u64::MAX-1, u64::MAX];
        let mut count = 0;
        for len in 0..=5 {
            for code in 0..3usize.pow(len as u32) {
                let mut n = code;
                let keys: Vec<u64> = (0..len).map(|_| { let k=alphabet[n%3]; n/=3; k }).collect();
                if keys.windows(2).any(|p| p[0] > p[1]) { continue; }
                for spare in 0..=2 {
                    let cap = len + spare;
                    for head in 0..cap.max(1) {
                        let rows = ring(keys.iter().map(|k| (*k, [0u8;48])).collect(), spare, head, || (42,[0;48]));
                        let (first, second) = rows.as_slices();
                        for query in queries {
                            let expected = if second.first().is_some_and(|r| r.0 == query) {
                                Ok(first.len())
                            } else if let Some(i) = keys.iter().rposition(|k| *k == query) {
                                Ok(i)
                            } else {
                                Err(keys.iter().position(|k| *k > query).unwrap_or(len))
                            };
                            assert_eq!(search(&rows, &query), expected, "keys={keys:?},head={head},query={query}");
                            count += 1;
                        }
                    }
                }
            }
        }
        println!("search comparisons={count}");
    }
    fn snapshot(tree: bool, len: usize, head: usize) -> Snapshot {
        let entries: Vec<_> = (0..len).map(|i| {
            let mut key = [0;32]; key[31]=i as u8;
            let mut signer = [0;20]; signer[19]=i as u8+1;
            (key, Validator { head:[0;4], signer:Address(signer), tail:[0;5] })
        }).collect();
        Snapshot { validators: if tree { L1Map::Large(entries.into_iter().collect()) }
            else { L1Map::Small(ring(entries,2,head,|| ([0;32],Validator{head:[0;4],signer:Address([255;20]),tail:[0;5]}))) }, tail:[0;2] }
    }
    #[test]
    fn real_search_composes_with_parent_in_both_layouts() {
        let mut count=0;
        for outer_tree in [false,true] {
            for inner_tree in [false,true] {
                for len in [0,1,2,3,12,33] {
                    for head in [0,1,2] {
                        for epoch in [2,3,4,1u64<<63,u64::MAX] {
                            let rows = vec![(3,snapshot(inner_tree,len,head)), (1u64<<63,snapshot(inner_tree,len,head)), (u64::MAX,snapshot(inner_tree,len,head))];
                            let by_epoch = if outer_tree { L1Map::Large(rows.into_iter().collect()) }
                                else { L1Map::Small(ring(rows,2,head,|| (0,snapshot(false,0,0)))) };
                            let state=Snapshots{by_epoch,middle:[0;7],epoch};
                            for value in 0..=len+1 {
                                let mut signer=[0;20]; signer[19]=value as u8;
                                let expected = [3,1u64<<63,u64::MAX].contains(&epoch) && value>0 && value<=len;
                                assert_eq!(is_active_validator(&state,&Address(signer)),expected);
                                for byte in [0,15,16,19] {
                                    let mut wrong=signer; wrong[byte]^=128;
                                    assert!(!is_active_validator(&state,&Address(wrong)));
                                    count+=1;
                                }
                                count+=1;
                            }
                        }
                    }
                }
            }
        }
        println!("caller comparisons={count}");
    }
}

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
