// JSON exchange writer specializations. Both values use the same unsigned wire encoding.
impl serde::Serialize for SystemNonce {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_nonce(serializer, self.0)
    }
}

#[inline(never)]
fn write_nonce<S: serde::Serializer>(serializer: S, value: u64) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(value)
}

impl serde::Serialize for Round {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        write_round(serializer, &self.0)
    }
}

#[inline(never)]
fn write_round<S: serde::Serializer>(serializer: S, value: &u64) -> Result<S::Ok, S::Error> {
    serializer.serialize_u64(*value)
}
