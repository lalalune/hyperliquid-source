#[no_mangle]
pub fn pull_member(it: &mut std::collections::btree_set::IntoIter<Key>) -> Option<Key> {
    it.next()
}

#[no_mangle]
pub fn pop_member(it: &mut std::collections::btree_set::IntoIter<Key>) -> Option<Key> {
    it.next_back()
}
