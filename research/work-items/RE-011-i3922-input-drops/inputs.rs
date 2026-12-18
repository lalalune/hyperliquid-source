#[inline(never)]
fn pop_hash(i: &mut std::collections::btree_map::IntoIter<u64, B256>) -> Option<(u64,B256)> {
    i.next()
}
type CallInputs = (TransactionRequest, Option<StateOverride>, Option<Box<BlockOverrides>>);
type EstimateInputs = (TransactionRequest, Option<StateOverride>);
fn keep_inputs() {
    black_box(std::ptr::drop_in_place::<CallInputs> as unsafe fn(*mut CallInputs));
    black_box(std::ptr::drop_in_place::<EstimateInputs> as unsafe fn(*mut EstimateInputs));
}
