pub enum RetracementWire {
    Pct(Text),
    Px(DecimalString),
}

impl Serialize for RetracementWire {
    #[inline(always)]
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Pct(v) => s.serialize_newtype_variant("RetracementWire", 0, "pct", v),
            Self::Px(v) => s.serialize_newtype_variant("RetracementWire", 1, "px", v),
        }
    }
}
