#[repr(transparent)]
pub struct Owned<T>(ManuallyDrop<T>);
impl<T> Drop for Owned<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // This wrapper owns its only field. Suppress automatic field glue.
        unsafe {
            ManuallyDrop::drop(&mut self.0);
        }
    }
}

#[test]
fn owned_release() {
    use std::cell::Cell;
    struct Count<'a>(&'a Cell<usize>);
    impl Drop for Count<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    let count = Cell::new(0);
    for len in [0, 1, 3] {
        let rows: Vec<_> = (0..len)
            .map(|_| Owned(ManuallyDrop::new(Count(&count))))
            .collect();
        drop(rows);
        assert_eq!(count.replace(0), len);
    }
    drop(Incoming::Nested(Owned(ManuallyDrop::new(Detailed::None))));
    drop(Incoming::Event(Owned(ManuallyDrop::new(Event::Last(0)))));
}
