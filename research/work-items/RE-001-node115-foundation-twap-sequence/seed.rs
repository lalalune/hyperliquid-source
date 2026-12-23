struct TimeSeed<T, Tag>(std::marker::PhantomData<(T, Tag)>);
impl<'de, T: serde::Deserialize<'de>, Tag> serde::de::DeserializeSeed<'de> for TimeSeed<T, Tag> {
    type Value = T;
    #[inline(never)]
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<T, D::Error> {
        T::deserialize(d)
    }
}
