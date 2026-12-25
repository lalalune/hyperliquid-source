#[derive(Eq, PartialEq)]
pub struct OtherKey([u8; 8]);
impl Hash for OtherKey {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(&self.0)
    }
}
