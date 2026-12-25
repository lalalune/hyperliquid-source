use fifo::{Key, Store};

#[cfg(block)]
type Payload = [u64; 47];
#[cfg(not(block))]
type Payload = usize;

pub fn update(store: &mut Store<Payload>, key: Key, value: Payload) {
    store.insert(key, value);
}

#[test]
fn retained_order() {
    let mut store = Store::new(128);
    for i in 0..=128u8 {
        let before = store.order().capacity();
        update(&mut store, [i; 32], 0);
        let after = if before == i as usize {
            4.max(2 * before)
        } else {
            before
        };
        assert_eq!(store.order().capacity(), after);
        update(&mut store, [i; 32], 1);
        assert_eq!(store.order().capacity(), after);
        assert!(
            store
                .order()
                .iter()
                .copied()
                .eq((i.saturating_sub(127)..=i).map(|x| [x; 32]))
        );
    }
}

#[test]
fn wrapped_key_growth() {
    use std::collections::VecDeque;
    for head in 0..8 {
        let mut q: VecDeque<Key> = VecDeque::with_capacity(8);
        for i in 0..8 + head {
            if i >= 8 {
                q.pop_front();
            }
            q.push_back([i; 32]);
        }
        q.push_back([8 + head; 32]);
        assert_eq!(q.capacity(), 16);
        let (a, b) = q.as_slices();
        assert_eq!(b.len(), if head >= 4 { head as usize + 1 } else { 0 });
        assert!(
            a.iter()
                .chain(b)
                .copied()
                .eq((head..=head + 8).map(|x| [x; 32]))
        );
    }
}
