// Spawned worker scope: the environment owns a Vec of 24-byte items with an
// out-of-line drop, plus three borrowed words; the result is returned in memory.
pub mod chans {
    use super::*;
    use std::hint::black_box;

    pub struct Item([u64; 3]);

    impl Drop for Item {
        #[inline(never)]
        fn drop(&mut self) {
            work(&self.0)
        }
    }

    #[inline(never)]
    #[track_caller]
    pub fn drive2(id: &LockId, x: &[u64; 2], a: bool) {
        let items: Vec<Item> = black_box(Vec::new());
        let y = black_box([0u64; 4]);
        let env = (items, x, &y, x);
        black_box(scope(id, #[inline(never)] move || ret::<_, [u64; 16]>(env), a));
    }
}
