//! #115 0x51ca4e0, after ledger_record::write_record returns Sent.
//! Project the arguments to the next writer or vector operation. The caller
//! supplies initialized record bytes, including its own fill for padding.
pub type Record = [u8; 248];
pub type Time = [u8; 12];

#[derive(Debug, PartialEq)]
pub enum Delivery {
    Line(Time),
    Append { index: u64, grow: bool },
    NoBlockTime,
    Group,
}

/// State starts at the same address as RDI in the three log closures.
/// The second clock is lazy. Its argument requests the 0.1 second adjustment.
/// Only Group writes the 280-byte output. Line and Append use record directly.
pub fn deliver(
    state: &[u8; 0xb69],
    first: Time,
    record: &Record,
    sample: impl FnOnce(bool) -> Time,
    group: &mut [u8; 280],
) -> Delivery {
    const SIGN: u64 = 1 << 63;
    const MODE: usize = 0x798 + 0xb0;
    let capacity = u64::from_le_bytes(state[MODE..MODE + 8].try_into().unwrap());
    if capacity == SIGN {
        return Delivery::Line(first);
    }
    if capacity < SIGN || capacity == SIGN + 1 {
        let index = u64::from_le_bytes(state[MODE + 16..MODE + 24].try_into().unwrap());
        return Delivery::Append {
            index,
            grow: index == capacity,
        };
    }
    let header = &state[0xb50..0xb68];
    if header[8..12] == [0; 4] {
        return Delivery::NoBlockTime;
    }
    let local = sample(state[0xb68] != 0);
    group[..248].copy_from_slice(record);
    group[248..256].copy_from_slice(&header[..8]);
    group[256..268].copy_from_slice(&local);
    group[268..].copy_from_slice(&header[8..20]);
    Delivery::Group
}
