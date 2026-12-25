use crate::err::L1Err;
pub struct Clearinghouse(pub [u64; 8]);
pub struct Clearinghouses(pub Vec<Clearinghouse>);

impl Clearinghouses {
    pub fn try_get(&self, asset: usize) -> Result<&Clearinghouse, L1Err> {
        self.0.get(asset / 10_000).ok_or(L1Err::UnknownPdi)
    }

    pub fn get(&self, asset: usize) -> &Clearinghouse {
        self.try_get(asset).unwrap()
    }
}
