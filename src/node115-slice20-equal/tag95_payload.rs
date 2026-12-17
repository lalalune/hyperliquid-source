//! Native model for the six slots at #115 0x922334. Variant names label
//! observations only. Use tag95 for raw words outside these cases.
use super::tag95_native::{self, Items};

pub enum Payload {
    Key([u8; 20]),
    Byte1(u8),
    Collection(Items),
    Slot3,
    Slot4,
    Byte5(u8),
}

impl Payload {
    /// Local tracker decision for two records already dispatched as 95.
    /// Keep the right payload for the next lookup at 0x53786c0 on success.
    /// On failure Rust drops it here, modeling the edge at 0x5379d60.
    pub fn retain_match(&self, right: Self) -> Option<Self> {
        let matched = match (self, &right) {
            (Self::Key(a), Self::Key(b)) => a == b,
            (Self::Byte1(a), Self::Byte1(b)) | (Self::Byte5(a), Self::Byte5(b)) => a == b,
            (Self::Collection(a), Self::Collection(b)) => tag95_native::equal(a, b),
            (Self::Slot3, Self::Slot3) | (Self::Slot4, Self::Slot4) => true,
            _ => false,
        };
        matched.then_some(right)
    }
}

#[cfg(test)]
mod tests {
    use super::Payload::*;

    #[test]
    fn selector_precedes_byte_comparison() {
        assert!(Byte1(7).retain_match(Byte5(7)).is_none());
        assert!(Slot3.retain_match(Slot4).is_none());
        assert!(matches!(Byte5(7).retain_match(Byte5(7)), Some(Byte5(7))));
    }

    #[test]
    fn retain_right_storage_across_representations() {
        use super::Items::*;
        let left = Collection(Tree([([9; 20], 42)].into()));
        let right = Collection(Queue([([9; 20], 42)].into()));
        assert!(matches!(left.retain_match(right), Some(Collection(Queue(q))) if q[0].1 == 42));
        assert!(
            left.retain_match(Collection(Queue([([9; 20], 43)].into())))
                .is_none()
        );
    }
}
