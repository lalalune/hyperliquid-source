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
