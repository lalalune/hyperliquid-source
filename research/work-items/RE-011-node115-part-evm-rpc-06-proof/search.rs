use node115_rpc_store_fifo::Key;
use std::collections::VecDeque;
#[unsafe(no_mangle)]
pub fn tx(d: &VecDeque<(Key, usize)>, k: &Key) -> Result<usize, usize> {
    d.binary_search_by(|r| r.0.cmp(k))
}
#[unsafe(no_mangle)]
pub fn block(d: &VecDeque<(Key, [u64; 47])>, k: &Key) -> Result<usize, usize> {
    d.binary_search_by(|r| r.0.cmp(k))
}

#[test]
fn across_split() {
    use node115_rpc_store_fifo::Store;
    let key = |v: u8| {
        let mut k = [0; 32];
        k[31] = v;
        k
    };
    let mut a = VecDeque::with_capacity(8);
    let mut b = VecDeque::with_capacity(8);
    let mut store = Store::new(8);
    assert_eq!(tx(&a, &key(0)), Err(0));
    assert_eq!(block(&b, &key(0)), Err(0));
    for v in 0..13 {
        let k = key(2 * v);
        store.insert(k, v);
        if a.len() == 8 {
            a.pop_front();
            b.pop_front();
        }
        a.push_back((k, v as usize));
        b.push_back((k, [v as u64; 47]));
    }
    assert_eq!(a.as_slices().0.len(), 3);
    assert_eq!(b.as_slices().1.len(), 5);
    store.insert(key(10), 99);
    let keys: Vec<_> = store.values().keys().copied().collect();
    assert_eq!(store.order().front(), Some(&key(10)));
    for v in 0..=255 {
        let k = key(v);
        let i = keys.iter().take_while(|x| **x < k).count();
        let expected = if keys.get(i) == Some(&k) {
            Ok(i)
        } else {
            Err(i)
        };
        assert_eq!(tx(&a, &k), expected);
        assert_eq!(block(&b, &k), expected);
    }
}
