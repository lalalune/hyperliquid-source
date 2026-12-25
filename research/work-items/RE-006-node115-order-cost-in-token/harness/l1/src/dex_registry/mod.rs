mod clearinghouses;

#[repr(C)]
pub struct Dex {
    pub head: [u64; 11],
    pub collateral: usize,
    pub rest: [u64; 150],
}

pub struct Registry {
    pub dexes: Vec<Dex>,
}
