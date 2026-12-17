impl<T: Decode> Decode for std::sync::Arc<T> {
    fn decode<D: Decoder>(d: &mut D) -> Result<Self, DecodeError> {
        Ok(std::sync::Arc::new(T::decode(d)?))
    }
}
