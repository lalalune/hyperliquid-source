use super::signature::Signature;

// The two 20-byte fields take distinct serialization calls in both writers.
pub struct Address(pub H160);

impl Serialize for Address {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

#[cfg(collection)]
#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub Vec<T>);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigPayload<'a> {
    pub multi_sig_user: Address,
    pub outer_signer: H160,
    pub action: &'a Action<'a>,
}

#[cfg_attr(collection, derive(Serialize), serde(rename_all = "camelCase"))]
pub struct MultiSigAction<'a> {
    pub signature_chain_id: U256,
    #[cfg(collection)]
    pub signatures: UnvalidatedCollection<Signature>,
    #[cfg(not(collection))]
    pub signatures: Vec<Signature>,
    pub payload: MultiSigPayload<'a>,
}

#[cfg(not(collection))]
impl Serialize for MultiSigAction<'_> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut fields = serializer.serialize_struct("MultiSigAction", 3)?;
        fields.serialize_field("signatureChainId", &self.signature_chain_id)?;
        fields.serialize_field("signatures", &self.signatures)?;
        fields.serialize_field("payload", &self.payload)?;
        fields.end()
    }
}
