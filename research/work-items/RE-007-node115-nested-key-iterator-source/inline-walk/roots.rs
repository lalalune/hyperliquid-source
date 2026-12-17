use native_filter::Value;
#[unsafe(no_mangle)]
pub fn tree_probes() -> [*const ();2] {
    [btree_map::Iter::<u64,Value>::next as *const (),btree_map::Iter::<Address, Map<u64,Value>>::next as *const ()]
}
