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
