use node115_validator_epoch_ring::{EpochLookup, InvalidView};

fn write_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn write_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn contains_signer_rejects_ascent_above_root_height() {
    let mut members = [0u8; 48];
    write_u64(&mut members, 0, 1u64 << 63);
    write_u64(&mut members, 8, 8);  // root = 8
    write_u64(&mut members, 16, 0); // position (height) = 0
    write_u64(&mut members, 24, 2); // remaining = 2 > root count (1)

    let mut root = [0u8; 0x498];
    write_u64(&mut root, 0x160, 8); // bogus non-zero parent on root
    write_u16(&mut root, 0x480, 0); // parent_idx = 0
    write_u16(&mut root, 0x482, 1); // count = 1

    let res = EpochLookup::Selected {
        epoch: 1,
        members: &members,
    }
    .contains_signer(&[1u8; 20], |addr| (addr == 8).then_some(root.as_slice()));
    assert_eq!(res, Err(InvalidView::Bounds));
}

#[test]
fn contains_signer_rejects_mismatched_parent_idx_cycle() {
    let mut members = [0u8; 48];
    write_u64(&mut members, 0, 1u64 << 63);
    write_u64(&mut members, 8, 8);  // root = 8
    write_u64(&mut members, 16, 1); // position (height) = 1
    write_u64(&mut members, 24, 4); // remaining = 4

    let mut root = [0u8; 0x498];
    write_u16(&mut root, 0x482, 1);  // count = 1
    write_u64(&mut root, 0x488, 16); // edge[0] = 16
    write_u64(&mut root, 0x490, 16); // edge[1] = 16 (aliased child)

    let mut leaf = [0u8; 0x498];
    write_u64(&mut leaf, 0x160, 8); // parent = 8
    write_u16(&mut leaf, 0x480, 0); // parent_idx = 0 (wrong when descended via edge[1])
    write_u16(&mut leaf, 0x482, 1); // count = 1

    let res = EpochLookup::Selected {
        epoch: 1,
        members: &members,
    }
    .contains_signer(&[1u8; 20], |addr| match addr {
        8 => Some(root.as_slice()),
        16 => Some(leaf.as_slice()),
        _ => None,
    });
    assert_eq!(res, Err(InvalidView::Bounds));
}
