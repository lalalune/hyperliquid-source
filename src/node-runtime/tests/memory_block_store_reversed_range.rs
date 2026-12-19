use node_runtime::peer_sync::MemoryBlockStore;

#[test]
fn memory_block_store_get_range_returns_empty_on_reversed_bounds() {
    let empty = MemoryBlockStore::new();
    assert!(empty.get_range(1, 0).is_empty());

    let mut store = MemoryBlockStore::new();
    store.insert_existing(5, vec![5]);
    store.insert_existing(10, vec![10]);

    assert!(store.get_range(10, 5).is_empty());
    assert_eq!(store.get_range(5, 10).len(), 2);
    assert_eq!(store.get_range(5, 5).len(), 1);
}
