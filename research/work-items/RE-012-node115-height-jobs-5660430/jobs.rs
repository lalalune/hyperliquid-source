// Compiled in the worker module. Only the two words used for the gate are known.
#[repr(C)]
pub struct State {
    pub pad: [u64; 0x8a],
    pub l1: L1,
}
pub fn cold_check(pool: &rayon_core::ThreadPool, state: &State) -> Option<Computed> {
    pool.install(move || {
        let l1 = &state.l1;
        if l1.inner.height == l1.inner.pad[2] {
            Some(compute(l1))
        } else {
            None
        }
    })
}

// A second job keeps the lock-latch setter shared.
pub fn release(pool: &rayon_core::ThreadPool, value: Vec<u8>) {
    pool.install(move || drop(value))
}
