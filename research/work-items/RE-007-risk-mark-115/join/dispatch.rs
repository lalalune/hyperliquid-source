// MIT. RE-007 #3916. Added to a temporary copy of rayon-core's registry module.
// This is a private adapter used only by join_context. Preserve Rayon dispatch
// but assemble the join task once the destination has been selected.
#[inline(always)]
pub(super) fn in_worker_join<A, B, OP, R>(a: A, b: B, make: impl FnOnce(A, B) -> OP) -> R
where
    OP: FnOnce(&WorkerThread, bool) -> R + Send,
    R: Send,
{
    // SAFETY: The same worker TLS contract used by registry::in_worker applies.
    // Both pointers are checked and used on the calling thread before returning.
    // The generated task is Send and remains scoped by the existing Rayon methods.
    unsafe {
        let owner = WorkerThread::current();
        if !owner.is_null() {
            return make(a, b)(&*owner, false);
        }
        let registry: &Registry = global_registry();
        let current = WorkerThread::current();
        if current.is_null() {
            std::hint::cold_path();
            registry.in_worker_cold(make(a, b))
        } else if (*current).registry().id() != registry.id() {
            std::hint::cold_path();
            registry.in_worker_cross(&*current, make(a, b))
        } else {
            make(a, b)(&*current, false)
        }
    }
}
