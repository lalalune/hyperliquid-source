// Keep the item release boundary seen at 0x183ed4d and 0x183ee8c.
// This is a probe of compiler inlining, not an inferred wire field.
#[repr(transparent)]
pub struct Item<T>(std::mem::ManuallyDrop<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Item<T> {
    #[inline(always)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        T::deserialize(d).map(|value| Self(std::mem::ManuallyDrop::new(value)))
    }
}

impl<T> Drop for Item<T> {
    #[inline(never)]
    fn drop(&mut self) {
        // SAFETY: The only constructor initializes the value. The private
        // field is never moved out or released before this exclusive drop.
        // ManuallyDrop prevents a second release, including on unwind.
        unsafe { std::mem::ManuallyDrop::drop(&mut self.0) }
    }
}
