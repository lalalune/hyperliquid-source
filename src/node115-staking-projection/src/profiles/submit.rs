//! Ordinary submission return path at #115 ELF VA 0x3f0e920.
const TREE: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    Buffer {
        address: u64,
        bytes: u64,
    },
    /// Drain the owning iterator to exhaustion. The two positions use
    /// different helpers and node layouts. None denotes a null root.
    Drain {
        second: bool,
        tree: Option<[u64; 3]>,
    },
}

/// Adapter for consume_profiles' submit callback. Supply the two native
/// four-word records returned by 0x368b9d0 and finish each cleanup before
/// returning to the caller. Unused words may contain arbitrary residue.
pub fn submit_epoch(
    epoch: u64,
    payload: &[u8; 33],
    update: impl FnOnce(u64, &[u8; 33], bool) -> [[u64; 4]; 2],
    mut finish: impl FnMut(Cleanup),
) -> u64 {
    let records = update(epoch, payload, true);
    if records[0][0] == TREE + 1 {
        return 0;
    }
    for (index, [tag, address, height, count]) in records.into_iter().enumerate() {
        if tag == TREE {
            finish(Cleanup::Drain {
                second: index == 1,
                tree: (address != 0).then_some([address, height, count]),
            });
        } else if index == 0 && tag != 0 {
            finish(Cleanup::Buffer {
                address,
                bytes: tag << 5,
            });
        }
    }
    1
}
