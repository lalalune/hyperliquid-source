#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Address(pub [u8; 20]);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(&self.0);
    }
}
#[inline(never)]
pub fn add(v: &mut Vec<Address>, a: Address) {
    v.push(a)
}

#[inline(never)]
pub fn append(v: &mut Vec<u64>, item: u64) {
    v.push(item)
}
