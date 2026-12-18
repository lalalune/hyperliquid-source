#[repr(C)]
#[derive(Eq)]
pub struct Composite(pub u64, pub [u8; 20]);
impl PartialEq for Composite {
    fn eq(&self, rhs: &Self) -> bool { self.1 == rhs.1 && self.0 == rhs.0 }
}
impl Ord for Composite {
    fn cmp(&self, rhs: &Self) -> std::cmp::Ordering {
        self.1.cmp(&rhs.1).then_with(|| self.0.cmp(&rhs.0))
    }
}
impl PartialOrd for Composite {
    fn partial_cmp(&self, rhs: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(rhs)) }
}
impl<'de> serde::Deserialize<'de> for Composite {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        <([u8; 20], u64) as serde::Deserialize>::deserialize(d).map(|(a,b)| Composite(b,a))
    }
}
