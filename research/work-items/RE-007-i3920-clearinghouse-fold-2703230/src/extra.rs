// Clean-room optional builder/extra metadata cloned per order for RE-007 #3920 (0x2703230).
pub type Address = [u8; 20];

fn clone_slice(s: &[[u64; 4]]) -> Vec<[u64; 4]> {
    s.to_vec()
}

pub struct VecWrap(pub Vec<[u64; 4]>);

impl Clone for VecWrap {
    #[inline]
    fn clone(&self) -> Self {
        Self(clone_slice(&self.0))
    }
}

#[derive(Clone)]
pub struct Extra {
    pub a: Address,
    pub x: u64,
    pub v: VecWrap,
}
