//! Ordering at #115 0x4d3caa0 after the tag 95 tail dispatch.
//! Restrict byte slots to 0 and 1 so subtraction produces an Ordering.
//! This is a checked subset, not a claim about all possible wire bytes.
use super::{tag95_native::Items, tag95_payload::Payload};
use core::cmp::Ordering;

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Ordered {
    Key([u8; 20]),
    Byte1(bool),
    Collection(Sequence),
    Slot3,
    Slot4,
    Byte5(bool),
}

pub struct Sequence(pub Items);

impl TryFrom<Payload> for Ordered {
    type Error = Payload;

    fn try_from(p: Payload) -> Result<Self, Payload> {
        Ok(match p {
            Payload::Key(key) => Self::Key(key),
            Payload::Byte1(v @ 0..=1) => Self::Byte1(v != 0),
            Payload::Collection(entries) => Self::Collection(Sequence(entries)),
            Payload::Slot3 => Self::Slot3,
            Payload::Slot4 => Self::Slot4,
            Payload::Byte5(v @ 0..=1) => Self::Byte5(v != 0),
            other => return Err(other),
        })
    }
}

impl PartialEq for Sequence {
    fn eq(&self, other: &Self) -> bool {
        super::tag95_native::equal(&self.0, &other.0)
    }
}
impl Eq for Sequence {}
impl PartialOrd for Sequence {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Sequence {
    #[inline(never)]
    fn cmp(&self, other: &Self) -> Ordering {
        use Items::*;
        match (&self.0, &other.0) {
            (Tree(a), Tree(b)) => a.iter().cmp(b.iter()),
            (Queue(a), Queue(b)) => a.iter().cmp(b.iter()),
            (Tree(a), Queue(b)) => a.iter().cmp(b.iter().map(|(k, v)| (k, v))),
            (Queue(a), Tree(b)) => a.iter().map(|(k, v)| (k, v)).cmp(b.iter()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_byte_domain() {
        for v in 0..=255 {
            for p in [Payload::Byte1(v), Payload::Byte5(v)] {
                assert_eq!(Ordered::try_from(p).is_ok(), v < 2);
            }
        }
    }

    #[test]
    fn cross_representation_prefix_and_unsigned_value() {
        let k = [0; 20];
        let tree = Sequence(Items::Tree([(k, u64::MAX)].into()));
        let queue = Sequence(Items::Queue([(k, u64::MAX)].into()));
        let longer = Sequence(Items::Queue([(k, u64::MAX), (k, 0)].into()));
        let smaller = Sequence(Items::Queue([(k, 0), (k, 1)].into()));
        assert!(tree == queue);
        assert_eq!(tree.cmp(&queue), Ordering::Equal);
        assert!(tree < longer);
        assert!(tree > smaller);
        assert!(smaller < tree);
    }
}
