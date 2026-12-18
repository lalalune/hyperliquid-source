// Body of Guard::drain in the build-only Tokio copy.
let (list, tx, sem) = (&mut *self.list, self.tx, self.sem);
struct Pending<'a, U>(&'a mut std::mem::ManuallyDrop<U>);

impl<U> Drop for Pending<'_, U> {
    #[inline(always)]
    fn drop(&mut self) {
        // SAFETY: the guard is armed only on the initialized pop result
        // and is forgotten before any manual destruction.
        unsafe { std::mem::ManuallyDrop::drop(self.0) }
    }
}

loop {
    let mut slot = list.pop_for_drop(tx);
    if !matches!(*slot, Some(Value(_))) {
        break;
    }
    let pending = Pending(&mut slot);
    sem.add_permit();
    std::mem::forget(pending);
    // SAFETY: the guard never wrote the slot and sem has no access to
    // this local. The Some(Value) test above still holds.
    let Some(Value(item)) = &mut *slot else {
        unsafe { std::hint::unreachable_unchecked() }
    };
    // SAFETY: item is initialized and uniquely borrowed. Both automatic
    // cleanups are disabled even if T::drop unwinds. No later slot reads.
    unsafe { std::ptr::drop_in_place(item) }
}
