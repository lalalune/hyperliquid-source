#[repr(C)]
#[derive(Eq, PartialEq)]
pub struct Wide(u64, u64, u64, [u8; 32], u8);
impl Ord for Wide {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match self.0.cmp(&other.0) { std::cmp::Ordering::Equal => (), result => return result }
        match self.1.cmp(&other.1) { std::cmp::Ordering::Equal => (), result => return result }
        match self.4.cmp(&other.4) { std::cmp::Ordering::Equal => (), result => return result }
        match self.2.cmp(&other.2) { std::cmp::Ordering::Equal => (), result => return result }
        self.3.cmp(&other.3)
    }
}
impl PartialOrd for Wide {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> { Some(self.cmp(other)) }
}
impl<'de> Deserialize<'de> for Wide {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let (a,b,t,c,h) = Deserialize::deserialize(d)?;
        Ok(Self(a,b,c,h,t))
    }
}
