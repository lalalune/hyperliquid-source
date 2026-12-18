#[inline(never)]
pub fn admit(t: &mut Tracker, user: &Address, n: u64) {
    t.nonces.entry(*user).or_default().push_back(n);
}
