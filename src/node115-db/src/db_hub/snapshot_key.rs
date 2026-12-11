//! Owned normal-return text for node #115's snapshot index formatter (0x46aa470).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotKey {
    bytes: [u8; 21],
    start: usize,
}
impl SnapshotKey {
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[self.start..]
    }
}
/// The index-zero literal and the two decimal namespaces are selected before formatting.
/// A decimal suffix always has at least one digit and has no leading padding.
pub fn format_snapshot_key(index: u64) -> SnapshotKey {
    let mut bytes = [0; 21];
    if index == 0 {
        bytes[12..].copy_from_slice(b"PURR/USDC");
        return SnapshotKey { bytes, start: 12 };
    }
    const BOUNDARY: u64 = 100_000_000;
    let (marker, mut value) = if index < BOUNDARY {
        (b'@', index)
    } else {
        (b'#', index - BOUNDARY)
    };
    let mut pos = bytes.len();
    loop {
        pos -= 1;
        bytes[pos] = b'0' + (value % 10) as u8;
        value /= 10;
        if value == 0 {
            break;
        }
    }
    pos -= 1;
    bytes[pos] = marker;
    SnapshotKey { bytes, start: pos }
}
