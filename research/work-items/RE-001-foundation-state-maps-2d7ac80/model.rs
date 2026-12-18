#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct Key(pub [u8; 20]);

impl<'de> Deserialize<'de> for Key {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <[u8; 20]>::deserialize(d).map(Self)
    }
}

pub struct Members(pub std::collections::BTreeSet<Key>, pub usize);

impl<'de> Deserialize<'de> for Members {
    #[inline(never)]
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Deserialize::deserialize(d).map(|(set, n)| Self(set, n))
    }
}
