//! RE-006 #3915. Spot metadata prefix and token lookup, a separate ThinLTO input.
#[repr(C)]
pub struct Meta {
    pub pairs: Vec<[usize; 4]>,
    pub tokens: Vec<[u8; 344]>,
    pub rest: [usize; 3],
    pub outcomes: u64,
}
pub fn token(m: &Meta, index: usize) -> &[u8; 344] {
    m.tokens.get(index).unwrap()
}
