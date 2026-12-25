use std::sync::Arc;
pub fn owned_tx(store: &mut Store<Arc<Vec<u8>>>, key: Key, value: Arc<Vec<u8>>) {
    store.insert(key, value)
}

#[cfg(test)]
mod ownership {
    use super::*;

    #[test]
    fn last_owner_and_external_owner() {
        let mut store = Store::new(1);
        let old = Arc::new(Vec::new());
        let weak = Arc::downgrade(&old);
        owned_tx(&mut store, [1; 32], old);
        assert!(weak.upgrade().is_some());
        let held = Arc::new(vec![7; 40]);
        owned_tx(&mut store, [1; 32], held.clone());
        assert!(weak.upgrade().is_none());
        assert_eq!(Arc::strong_count(&held), 2);
        owned_tx(&mut store, [2; 32], Arc::new(vec![8]));
        assert_eq!(Arc::strong_count(&held), 1);
        assert_eq!(held.as_slice(), &[7; 40]);
    }

    #[test]
    fn immediate_eviction() {
        let value = Arc::new(Vec::with_capacity(32));
        let weak = Arc::downgrade(&value);
        owned_tx(&mut Store::new(0), [3; 32], value);
        assert!(weak.upgrade().is_none());
    }
}
