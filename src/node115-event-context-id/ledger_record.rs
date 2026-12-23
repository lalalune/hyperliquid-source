//! Node #115 event closure inputs at 0x51fbe10, 0x51fc5d0 and 0x51fc750.
//! Context and token table pointees are supplied separately. No host pointers
//! or uninitialized bytes are read from the target.
use node115_event_context_id::event_context;

#[derive(Clone, Copy)]
pub enum Capture<'a> {
    First(&'a [u8; 0x35]),
    Second(&'a [u8; 0x4a]),
    Third(&'a [u8; 0x36]),
}

#[derive(Debug, PartialEq)]
pub enum Outcome {
    Disabled,
    MissingToken(u64),
    Sent,
}

fn word(bytes: &[u8], start: usize) -> u64 {
    u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
}

const POWERS: [f64; 256] = {
    let mut table = [1.0; 256];
    let mut n = 1;
    while n < table.len() {
        table[n] = table[n - 1] * 10.0;
        n += 1;
    }
    table
};

/// Project only the defined record stores before the send call. Unwritten
/// bytes retain the caller's fill. MissingToken represents the panic edge.
/// The first argument is the qword at state +0x798.
pub fn write_record(
    sink: u64,
    input: Capture<'_>,
    context: &[u8; 0x6c],
    tokens: &[[u8; 0x158]],
    out: &mut [u8; 0xf8],
) -> Outcome {
    const NICHE: u64 = 1 << 63;
    if sink == NICHE {
        return Outcome::Disabled;
    }
    let (bytes, variant, amount_at, mode_at, suppress): (&[u8], u64, usize, usize, bool) =
        match input {
            Capture::First(row) => (row, 0, 0x10, 0x34, false),
            Capture::Second(row) => (row, 1, 0, 0x48, false),
            Capture::Third(row) => (row, 2, 0, 0x34, row[0x35] != 0),
        };
    let identifier = if !suppress && context[..4] == 1_u32.to_le_bytes() {
        event_context(bytes[mode_at], word(context, 0x28), word(context, 8), 0)
    } else {
        [0; 32]
    };
    let index = word(bytes, amount_at + 8);
    let Some(token) = tokens.get(index as usize) else {
        return Outcome::MissingToken(index);
    };
    let amount = word(bytes, amount_at) as f64 / POWERS[token[0x49] as usize];
    out[..8].copy_from_slice(&(NICHE + variant).to_le_bytes());
    out[8..16].copy_from_slice(&amount.to_le_bytes());
    out[16..36].copy_from_slice(&bytes[0x20..0x34]);
    match input {
        Capture::First(_) => {}
        Capture::Second(row) => {
            out[36..56].copy_from_slice(&row[0x34..0x48]);
            out[56] = row[0x49];
        }
        Capture::Third(row) => out[36] = row[0x35],
    }
    out[0xc8..0xe8].copy_from_slice(&identifier);
    out[0xe8..0xf4].copy_from_slice(&context[0x60..]);
    Outcome::Sent
}
