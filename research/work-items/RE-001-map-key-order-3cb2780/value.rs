#[derive(Eq, PartialEq)]
pub struct Limbs(pub [u64; 4]);
impl Ord for Limbs {
    fn cmp(&self, rhs: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering::*;
        let mut diff = 0;
        let mut borrow = 0;
        for i in 0..4 {
            let mut word = 0;
            borrow = std::arch::x86_64::_subborrow_u64(borrow, self.0[i], rhs.0[i], &mut word);
            diff |= word;
        }
        if diff == 0 {
            Equal
        } else if borrow != 0 {
            Less
        } else {
            Greater
        }
    }
}
impl PartialOrd for Limbs {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl<'de> Deserialize<'de> for Limbs {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Deserialize::deserialize(d).map(Self)
    }
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Eight {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
}
#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub enum Tag {
    A,
    B,
    C,
    D,
    E,
    F,
    G,
    H,
    I,
    J,
    K,
    L,
    M,
    N,
    O,
    Payload(Eight),
}
impl<'de> Deserialize<'de> for Tag {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let n = u8::deserialize(d)?;
        use Eight::*;
        let inner = [A, B, C, D, E, F, G, H].map(Tag::Payload);
        let outer = [
            Self::A,
            Self::B,
            Self::C,
            Self::D,
            Self::E,
            Self::F,
            Self::G,
            Self::H,
            Self::I,
            Self::J,
            Self::K,
            Self::L,
            Self::M,
            Self::N,
            Self::O,
        ];
        inner
            .into_iter()
            .chain(outer)
            .nth(n.into())
            .ok_or_else(|| serde::de::Error::custom("tag"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carry_propagates_across_each_boundary() {
        let max = u64::MAX;
        let keys = [
            [0; 4],
            [1, 0, 0, 0],
            [max, 0, 0, 0],
            [0, 1, 0, 0],
            [max, max, 0, 0],
            [0, 0, 1, 0],
            [max, max, max, 0],
            [0, 0, 0, 1],
            [max; 4],
        ];
        for (i, a) in keys.iter().enumerate() {
            for (j, b) in keys.iter().enumerate() {
                assert_eq!(Limbs(*a).cmp(&Limbs(*b)), i.cmp(&j));
            }
        }
        assert!(keys[2] > keys[3]);
    }

    #[test]
    fn payload_follows_unit_variants() {
        assert_eq!(std::mem::size_of::<Tag>(), 1);
        assert!(Tag::A < Tag::O && Tag::O < Tag::Payload(Eight::A));
        assert!(Tag::Payload(Eight::A) < Tag::Payload(Eight::H));
    }
}
