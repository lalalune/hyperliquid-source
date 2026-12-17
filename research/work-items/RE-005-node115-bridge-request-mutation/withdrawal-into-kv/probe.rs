use hard_quorum_policy::NoVoter;
#[no_mangle]
pub fn wide<'a>(
    it: &mut std::collections::btree_map::Iter<'a, NoVoter, [u8; 72]>,
) -> Option<(&'a NoVoter, &'a [u8; 72])> {
    it.next()
}
#[no_mangle]
pub fn narrow<'a>(
    it: &mut std::collections::btree_map::Iter<'a, NoVoter, ()>,
) -> Option<(&'a NoVoter, &'a ())> {
    it.next()
}
