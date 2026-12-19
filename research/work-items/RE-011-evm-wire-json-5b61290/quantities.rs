mod quantity {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(&ruint::aliases::U64::from_limbs([*v]), s)
    }
}
mod wide {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        serde::Serialize::serialize(
            &ruint::aliases::U128::from_limbs([*v as u64, (*v >> 64) as u64]),
            s,
        )
    }
}
mod optional {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        match v {
            Some(n) => s.serialize_some(&ruint::aliases::U64::from_limbs([*n])),
            None => s.serialize_none(),
        }
    }
}
pub enum TxKind {
    Create,
    Call(Address),
}
impl Serialize for TxKind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Create => s.serialize_none(),
            Self::Call(a) => s.serialize_some(a),
        }
    }
}
