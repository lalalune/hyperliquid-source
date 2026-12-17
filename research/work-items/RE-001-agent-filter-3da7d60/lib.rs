#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
pub struct Key<const N: usize>(pub [u8; N]);
impl<const N: usize> std::hash::Hash for Key<N> {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
pub type Address = Key<20>;
#[inline(never)]
pub fn add(v: &mut Vec<Address>, a: Address) {
    v.push(a)
}

#[inline(never)]
pub fn append(v: &mut Vec<u64>, item: u64) {
    v.push(item)
}
