//! Node #115, 0x16815e0 through the first lead dispatch at 0x1681690.
//! Independent scan for comparison with the scalar validator.

// The dispatch at 0x1681690 indexes a byte by the unsigned lead.
const fn widths() -> [u8; 256] {
    let mut table = [0; 256];
    let mut i = 0;
    while i < table.len() {
        table[i] = match i {
            0..=0x7f => 1,
            0xc2..=0xdf => 2,
            0xe0..=0xef => 3,
            0xf0..=0xf4 => 4,
            _ => 0,
        };
        i += 1;
    }
    table
}
static WIDTHS: [u8; 256] = widths();

// Enter only on an ASCII byte. As at 0x1681637, peel one byte if
// misaligned. Otherwise scan complete pairs and finish bytewise from
// the start of the first mixed pair, including its first lane.
fn advance_ascii(bytes: &[u8], mut i: usize) -> usize {
    if bytes[i..].as_ptr().addr() & 7 != 0 {
        return i + 1;
    }
    for pair in bytes[i..].as_chunks::<16>().0 {
        let [low, high] = pair.as_chunks::<8>().0 else {
            unreachable!()
        };
        let bits = u64::from_ne_bytes(*low) | u64::from_ne_bytes(*high);
        if bits & 0x8080_8080_8080_8080 != 0 {
            break;
        }
        i += 16;
    }
    while i < bytes.len() && bytes[i].is_ascii() {
        i += 1;
    }
    i
}

/// Return the ASCII prefix length and the first non-ASCII lead's table
/// width. Zero marks an invalid lead. No continuation has been consumed.
pub fn first_lead(bytes: &[u8]) -> (usize, Option<u8>) {
    let mut i = 0;
    while i < bytes.len() {
        let lead = bytes[i];
        if !lead.is_ascii() {
            return (i, Some(WIDTHS[lead as usize]));
        }
        i = advance_ascii(bytes, i);
    }
    (i, None)
}
