// The RPC data and operation are ABI probes. Only LockId::track is compared.
pub mod chans {
    use super::*;
    use std::hint::black_box;

    const STRIDE: usize = 32;
    const WORDS: usize = 44;

    #[repr(C)]
    struct Update(Vec<[u8; STRIDE]>, Detail);

    struct Detail([u64; WORDS]);

    impl Drop for Detail {
        // Opaque call that may unwind, standing in for 0x4f34080.
        #[inline(never)]
        fn drop(&mut self) {
            work(&self.0)
        }
    }

    const _: () = assert!(std::mem::offset_of!(Update, 1) == 24);
    const _: () = assert!(size_of::<Update>() == 24 + 8 * WORDS);

    #[inline(never)]
    #[track_caller]
    pub fn drive2(id: &LockId, x: &[u64; 2], a: bool) {
        let key = black_box([0u8; 32]);
        let value = black_box(Box::new(Update(Vec::new(), Detail([0; WORDS]))));
        let env = (x, &key, value, std::panic::Location::caller());
        scope(id, #[inline(never)] move || work(env), a);
    }
}
