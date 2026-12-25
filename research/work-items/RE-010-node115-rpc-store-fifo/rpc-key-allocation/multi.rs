extern crate fifo;
pub fn transaction(store: &mut fifo::Store<usize>, key: fifo::Key, value: usize) {
    store.insert(key, value);
}
pub fn block(store: &mut fifo::Store<[u64; 47]>, key: fifo::Key, value: [u64; 47]) {
    store.insert(key, value);
}
pub fn tx_row(
    rows: &mut std::collections::VecDeque<fifo::flat::TransactionRow>,
    row: fifo::flat::TransactionRow,
    rank: usize,
) {
    rows.insert(rank, row);
}
pub fn block_row(
    rows: &mut std::collections::VecDeque<fifo::flat::BlockRow>,
    row: fifo::flat::BlockRow,
    rank: usize,
) {
    rows.insert(rank, row);
}
