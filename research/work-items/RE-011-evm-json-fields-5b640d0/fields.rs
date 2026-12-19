// MIT. JSON serialization of existing wire fields only.
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub y_parity: bool,
}

pub struct Parity(u64);
impl Serialize for Parity {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        quantity::serialize(&self.0, s)
    }
}
pub struct SignatureFields {
    r: U256,
    s: U256,
    y_parity: Option<Parity>,
    v: Option<Parity>,
}
impl Serialize for SignatureFields {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Signature", 3 + usize::from(self.v.is_some()))?;
        st.serialize_field("r", &self.r)?;
        st.serialize_field("s", &self.s)?;
        st.serialize_field("yParity", &self.y_parity)?;
        if self.v.is_some() {
            st.serialize_field("v", &self.v)?;
        }
        st.end()
    }
}
impl Serialize for Signature {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bit = u64::from(self.y_parity);
        SignatureFields {
            r: U256(self.r.0),
            s: U256(self.s.0),
            y_parity: Some(Parity(bit)),
            v: Some(Parity(bit)),
        }
        .serialize(s)
    }
}
