//! Support attached to a global vote entry in node #115.
//! The caller at 0x28b1477 uses the first map for 32-byte keys and the
//! second, 32 bytes later, for addresses. Both maps have zero-sized values.

use crate::l1_map::L1Map;

#[derive(Default)]
pub struct VoteSupport {
    pub keys: L1Map<[u8; 32], ()>,
    pub addresses: L1Map<[u8; 20], ()>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn support_is_created_once_and_keeps_voter_types_separate() {
        let mut proposals = L1Map::new();
        let support: &mut VoteSupport = proposals.entry(1).or_default();
        assert_eq!(std::mem::size_of::<VoteSupport>(), 64);
        assert_eq!(std::mem::offset_of!(VoteSupport, addresses), 32);
        assert!(support.keys.is_empty() && support.addresses.is_empty());
        assert_eq!(support.keys.insert([7; 32], ()), None);
        assert!(support.addresses.is_empty());
        assert_eq!(support.addresses.insert([7; 20], ()), None);
        let same = proposals.entry(1).or_default();
        assert_eq!(same.keys.insert([7; 32], ()), Some(()));
        assert_eq!(same.addresses.insert([7; 20], ()), Some(()));
        let other = proposals.entry(2).or_default();
        assert!(other.keys.is_empty() && other.addresses.is_empty());
    }
}
