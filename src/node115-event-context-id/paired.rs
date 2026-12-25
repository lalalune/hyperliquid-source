use node115_event_context_id::event_context;

/// Local branch at #115 0x23e8f70 and five siblings. Inputs are the
/// sign-tested LEA index, its base, the state fields and a separate +0x58
/// qword. None means control bypasses both context blocks. A selected
/// block with a non-one state tag instead writes a full zero buffer.
pub fn paired_event_context(
    index: u64,
    base: u64,
    state_tag: u32,
    mode: u8,
    word_28: u64,
    word_08: u64,
    word_58: u64,
) -> Option<[u8; 32]> {
    let selector = if (index as i64) < 0 {
        base.wrapping_add(index).wrapping_add(1)
    } else {
        0
    };
    let third = match selector {
        0 => word_58,
        1 => 0,
        _ => return None,
    };
    Some(if state_tag == 1 {
        event_context(mode, word_28, word_08, third)
    } else {
        [0; 32]
    })
}

/// State prefixes reached via entry R9 in the six paired callers.
/// The slice lengths cover only the observed reads, not the full state.
#[derive(Clone, Copy)]
pub enum PairedState<'a> {
    ModeB9a(&'a [u8; 0xb9b]),
    Mode170a(&'a [u8; 0x170b]),
}

/// Project the identifier and the companion flag at the paired join.
/// Entry R8 supplies both the discriminator and the optional third word.
/// The state and record bytes must reflect the values at the observed loads.
pub fn record_context(record: &[u8; 0x60], state: PairedState<'_>) -> (bool, Option<[u8; 32]>) {
    const SENTINEL: u64 = 1 << 63;
    let kind = u64::from_le_bytes(record[..8].try_into().unwrap());
    if kind > SENTINEL {
        return (true, None);
    }
    let forced = kind == SENTINEL;
    let prefix: &[u8] = match state {
        PairedState::ModeB9a(bytes) => bytes,
        PairedState::Mode170a(bytes) => bytes,
    };
    if prefix[..4] != 1_u32.to_le_bytes() {
        return (forced, Some([0; 32]));
    }
    let extra = if forced {
        0
    } else {
        u64::from_le_bytes(record[0x58..].try_into().unwrap())
    };
    let id = event_context(
        prefix[prefix.len() - 1],
        u64::from_le_bytes(prefix[0x28..0x30].try_into().unwrap()),
        u64::from_le_bytes(prefix[8..16].try_into().unwrap()),
        extra,
    );
    (forced, Some(id))
}
