//! Volumes of both sides.
use crate::qtys::impl_ntl::Ntl;

/// `add` counts maker volume and `cross` taker volume.
#[derive(Clone, Copy, Default)]
pub struct Vlm {
    pub add: Ntl,
    pub cross: Ntl,
}
impl Vlm {
    #[inline]
    pub fn total(&self) -> Ntl {
        let total = self.cross + self.add;
        total
    }
    #[inline]
    pub fn accrue(&mut self, b: Self) {
        self.add += b.add;
        self.cross += b.cross;
    }
}
