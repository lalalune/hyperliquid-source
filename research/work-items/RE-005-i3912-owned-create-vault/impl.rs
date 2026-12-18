impl Serialize for CreateVaultAction {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut record = serializer.serialize_struct(
            "CreateVaultAction",
            4 + if Option::is_none(&self.max_usdc_fee) { 0 } else { 1 },
        )?;
        record.serialize_field("name", &self.name)?;
        record.serialize_field("description", &self.description)?;
        record.serialize_field("initialUsd", &self.initial_usd)?;
        record.serialize_field("nonce", &self.nonce)?;
        if !Option::is_none(&self.max_usdc_fee) {
            record.serialize_field("maxUsdcFee", &self.max_usdc_fee)?;
        } else {
            record.skip_field("maxUsdcFee")?;
        }
        record.end()
    }
}
