#[repr(C)]
pub struct Outcome {
    pub head: Option<[u64; 5]>,
    pub x1: Option<Vec<[u8; 32]>>,
    pub x2: Option<Vec<[u8; 32]>>,
    pub x3: Option<Vec<[u8; 32]>>,
    pub x4: Option<Vec<[u8; 32]>>,
    pub price: u64,
    pub tail: [u64; 62],
}
