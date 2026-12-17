//! One value per book side.
use hl_re006_ob_ext::Side;

pub struct Pair<T>(pub [T; 2]);
impl<T> Pair<T> {
    #[inline(never)]
    pub(crate) fn map_mut<U>(&mut self, f: &impl Fn(Side, &mut T) -> U) -> Pair<U> {
        let a = f(Side::A, &mut self.0[0]);
        let b = f(Side::B, &mut self.0[1]);
        Pair([a, b])
    }
}
impl<T> std::ops::Index<Side> for Pair<T> {
    type Output = T;
    #[inline]
    fn index(&self, s: Side) -> &T { match s { Side::A => &self.0[0], Side::B => &self.0[1] } }
}
impl<T> std::ops::IndexMut<Side> for Pair<T> {
    #[inline]
    fn index_mut(&mut self, s: Side) -> &mut T { match s { Side::A => &mut self.0[0], Side::B => &mut self.0[1] } }
}
