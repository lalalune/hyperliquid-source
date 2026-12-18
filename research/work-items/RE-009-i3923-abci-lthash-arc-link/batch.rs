#[inline(never)]
pub(super) unsafe fn batch(t: &mut Table, iter: Keys) {
    let mut b = rocksdb::WriteBatch::default();
    for k in iter.0.map(|(key, _)| key) {
        #[inline]
        unsafe fn full_key(db: &[u64; 27], k: &Key) -> Vec<u8> {
            [slot_key(db, k), Vec::new()].concat()
        }
        b.delete(full_key(&t.db, &k));
    }
    flush(b, t);
}
