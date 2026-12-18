#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Address(User);
impl std::hash::Hash for Address {
    fn hash<H: std::hash::Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}
#[no_mangle]
pub fn address_mut(
    m: &mut IndexMap<Address, SpotUserState>,
    k: Address,
) -> Option<&mut SpotUserState> {
    m.get_mut(&k)
}
#[no_mangle]
pub fn address_entry(m: &mut IndexMap<Address, SpotUserState>, k: Address) -> &mut SpotUserState {
    m.entry(k).or_default()
}
