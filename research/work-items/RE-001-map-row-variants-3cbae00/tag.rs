// Layout model only. The tag names and input format are unknown.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Code {
    A,
    B,
    C,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    One(bool),
    Two(u64, Code),
}

impl<'de> serde::Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (number, byte) = <(Option<u64>, u8)>::deserialize(d)?;
        match (number, byte) {
            (None, b @ 0..=1) => Ok(Key::One(b != 0)),
            (Some(n), 0) => Ok(Key::Two(n, Code::A)),
            (Some(n), 1) => Ok(Key::Two(n, Code::B)),
            (Some(n), 2) => Ok(Key::Two(n, Code::C)),
            _ => Err(serde::de::Error::custom("invalid model code")),
        }
    }
}
