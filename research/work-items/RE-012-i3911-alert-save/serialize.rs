// Model the threshold read before the MessagePack map header call.
impl Serialize for AlertConfig {
    #[inline]
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let threshold = self.bucket_limit_mult_threshold;
        let mut object = serializer.serialize_struct("AlertConfig", 1)?;
        object.serialize_field("bucket_limit_mult_threshold", &threshold)?;
        object.end()
    }
}
