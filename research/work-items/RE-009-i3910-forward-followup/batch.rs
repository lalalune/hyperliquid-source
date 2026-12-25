// Model a distinct release of the receipt vector. The field stays a
// three-word owner. All elements and the allocation belong to this vector.
#[repr(transparent)]
pub struct Batch<T>(std::mem::ManuallyDrop<Vec<T>>);

impl<T> From<Vec<T>> for Batch<T> {
    fn from(rows: Vec<T>) -> Self {
        Self(std::mem::ManuallyDrop::new(rows))
    }
}

impl<T> Drop for Batch<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: from() takes exclusive ownership. This is the only manual
        // drop, and ManuallyDrop suppresses a second drop during unwinding.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}

impl<T: serde::Serialize> serde::Serialize for Batch<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

const _: () = {
    type Item = crate::evm::Receipt;
    assert!(std::mem::size_of::<Batch<Item>>() == std::mem::size_of::<Vec<Item>>());
    assert!(std::mem::align_of::<Batch<Item>>() == std::mem::align_of::<Vec<Item>>());
};
