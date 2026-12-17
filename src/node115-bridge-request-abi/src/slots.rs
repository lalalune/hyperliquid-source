use crate::WithdrawalInputs;

/// Local position within one sorted collection of 32-byte keys.
#[derive(Debug, PartialEq, Eq)]
pub enum SlotProbe {
    /// Existing auxiliary value displaced by this request.
    Replaced { index: usize, previous: [u8; 72] },
    /// Child edge or insertion position. No allocation or descent performed.
    Vacant(usize),
}

impl WithdrawalInputs {
    /// One non-null tree node on the occupied path of #115 0x3cddd50.
    /// Requires an initialized, sorted snapshot. Reject a non-one tag,
    /// missing header or count exceeding the eleven inline key slots.
    pub fn probe_tree_node(&self, node: &mut [u8]) -> Option<SlotProbe> {
        let count = u16::from_le_bytes(node.get(0x482..0x484)?.try_into().ok()?) as usize;
        if self.tagged[0] != 1 || count > 11 {
            return None;
        }
        let key = &self.tagged[1..];
        for (index, stored) in node[..count * 32].chunks_exact(32).enumerate() {
            match key.cmp(stored) {
                core::cmp::Ordering::Less => return Some(SlotProbe::Vacant(index)),
                core::cmp::Ordering::Greater => continue,
                core::cmp::Ordering::Equal => {
                    // Eight bytes separate the eleven keys from the first value.
                    let start = 0x168 + index * 72;
                    let slot = (&mut node[start..start + 72]).try_into().unwrap();
                    return Some(self.replace_slot(index, slot));
                }
            }
        }
        Some(SlotProbe::Vacant(count))
    }

    fn replace_slot(&self, index: usize, slot: &mut [u8; 72]) -> SlotProbe {
        SlotProbe::Replaced {
            index,
            previous: core::mem::replace(slot, self.auxiliary),
        }
    }
}
