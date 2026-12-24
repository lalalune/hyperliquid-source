//! Shared insertion before slab allocation, at 0x58df360 and 0x58df790.
pub type Slot = [u8; 0x110];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Book {
    A,
    B,
}

impl Book {
    pub const fn stride(self) -> usize {
        match self {
            Self::A => 0x2b8,
            Self::B => 0x2c8,
        }
    }
}

pub(crate) fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
}

#[derive(Debug, PartialEq, Eq)]
pub struct Prepared {
    pub total: u64,
    pub previous: (u64, u64),
    pub next: Option<u64>,
    /// Defined journal prefix. Bytes 16..24 are unspecified on a miss.
    pub prefix: [u8; 77],
}

/// Project normal completion, including return from the overflow diagnostic.
/// The caller supplies the post-maintenance carry and level tail pair.
pub fn prepare(
    slots: &[Slot],
    tail: (u64, u64),
    carry: (u64, u64),
    order: &Slot,
    context: u64,
    total: u64,
) -> Prepared {
    let mut prefix = [0; 77];
    prefix[..8].copy_from_slice(&2u64.to_le_bytes());
    let hit = (carry.0 == 1)
        .then(|| slots.get(carry.1 as usize))
        .flatten()
        .filter(|row| word(*row, 0) != 2);
    let previous = if let Some(row) = hit {
        prefix[8] = 1;
        prefix[16..24].copy_from_slice(&row[0xf0..0xf8]);
        (word(row, 0), word(row, 8))
    } else {
        tail
    };
    prefix[24..32].copy_from_slice(&order[0xe0..0xe8]);
    prefix[32..40].copy_from_slice(&order[0xb0..0xb8]);
    prefix[40..48].copy_from_slice(&context.to_le_bytes());
    prefix[48..76].copy_from_slice(&order[0xf0..0x10c]);
    prefix[76] = order[0xd2];
    Prepared {
        total: total.saturating_add(word(order, 0xe0)),
        previous,
        next: hit.map(|_| carry.1),
        prefix,
    }
}

#[test]
fn full_width_discriminants() {
    let mut row = [0; 0x110];
    row[0] = 2;
    row[4] = 1;
    let probe = |tag| prepare(&[row], (1, 3), (tag, 0), &row, 9, 0);
    assert_eq!(probe(1).next, Some(0));
    assert_eq!(probe(1 + (1 << 32)).previous, (1, 3));
}
