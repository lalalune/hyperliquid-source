unsafe fn full_key(db: &[u64; 27], k: &Key) -> Vec<u8> {
    let parts = Parts(std::mem::ManuallyDrop::new([slot_key(db, k), Vec::new()]));
    parts.0.concat()
}

mod builders {
    use super::*;

    #[repr(transparent)]
    pub(super) struct Parts(pub(super) std::mem::ManuallyDrop<[Vec<u8>; 2]>);

    impl Drop for Parts {
        fn drop(&mut self) {
            // The array belongs to this wrapper. ManuallyDrop suppresses
            // automatic field teardown after this single release.
            unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
        }
    }

    #[inline(never)]
    pub(super) unsafe fn batch(t: &mut Table, iter: impl Iterator<Item = Key>) {
        let mut b = rocksdb::WriteBatch::default();
        for k in iter {
            b.delete(full_key(&t.db, &k));
        }
        flush(b, t);
    }
