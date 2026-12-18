#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    One(bool),
    Two(u64, bool),
}
impl<'de> serde::Deserialize<'de> for Key {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <(Option<u64>, bool)>::deserialize(d).map(|(v,b)| match v {
            Some(v) => Key::Two(v,b),
            None => Key::One(b),
        })
    }
}
