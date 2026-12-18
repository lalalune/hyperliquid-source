use l1::hard_quorum_policy::NoVoter;
use std::collections::btree_map::Iter;

pub struct Clock(pub [u32; 3]);

pub fn hvs_next<'a>(it: &mut Iter<'a, NoVoter, Clock>) -> Option<(&'a NoVoter, &'a Clock)> {
    it.next()
}
