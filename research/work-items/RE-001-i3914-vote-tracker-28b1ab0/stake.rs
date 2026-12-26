pub struct StakeMap(pub L1Map<Address, u64>);
impl StakeMap {
    #[inline(always)]
    pub fn contains(&self, a: &Address) -> bool {
        self.0.contains_key(a)
    }
    #[inline(never)]
    pub fn enough(&self, voters: &std::collections::BTreeSet<Address>) -> bool {
        voters.iter().filter(|a| self.contains(a)).count() > 1
    }
}
#[inline(never)]
pub fn ring(v: &VecDeque<(Address, u64)>, a: &Address) -> Result<usize, usize> {
    v.binary_search_by(|(k, _)| k.cmp(a))
}
