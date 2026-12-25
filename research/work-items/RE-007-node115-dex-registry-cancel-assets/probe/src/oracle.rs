#[repr(C)]
pub struct Px { pub pad0: [u64; 4], pub px: Box<u64>, pub pad1: [u64; 7] }
#[repr(C)]
pub struct Oracle { pub pxs: Vec<Px> }
impl Oracle {
    pub fn px(&self, idx: usize) -> &u64 { &self.pxs[idx].px }
}
