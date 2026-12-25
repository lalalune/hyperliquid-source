//! Detached index reserve at the vacant ledger writer's call (0x3ec8400).

fn word(bytes: &[u8], start: usize) -> usize {
    usize::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
}

fn capacity(size: usize) -> usize {
    if size <= 8 {
        size - 1
    } else {
        size - size / 8
    }
}

// A padding lane of a short table may wrap onto an occupied bucket.
fn vacant(ctrl: &[u8], size: usize, hash: usize) -> Option<usize> {
    let mut group = hash & (size - 1);
    for step in 1..=size.div_ceil(16) {
        if let Some(lane) = ctrl[group..group + 16].iter().position(|&b| b >= 128) {
            let slot = (group + lane) & (size - 1);
            return if ctrl[slot] >= 128 {
                Some(slot)
            } else {
                ctrl[..size].iter().position(|&b| b >= 128)
            };
        }
        group = (group + step * 16) & (size - 1);
    }
    None
}

/// Reserve one entry on the allocating path of 0x3edb5d0, before reprobe.
/// Call only for an empty (not deleted) insertion slot with zero growth.
/// Supply a fresh aligned synthetic allocation base. The detached table is
/// reverse indices followed by controls and their 16-byte extension. Empty
/// index words in the new allocation are modeled with zero backing.
/// Returns allocation bytes. None leaves inputs intact for unsupported
/// storage, allocation failure or an in-place rehash decision.
pub fn resize_index(
    ledger: &mut [u8],
    rows: &[u8],
    table: &mut Vec<u8>,
    base: usize,
) -> Option<usize> {
    *table = resized(ledger, rows, table, base)?;
    Some(table.len())
}

fn resized(ledger: &mut [u8], rows: &[u8], table: &[u8], base: usize) -> Option<Vec<u8>> {
    ledger.get(..0x98)?;
    let n = word(ledger, 0x90);
    let size = word(ledger, 0x80).checked_add(1)?;
    if !size.is_power_of_two()
        || size == 2
        || word(ledger, 0x88) != 0
        || n != word(ledger, 0x70)
        || n > rows.len() / 152
        || n > capacity(size)
        || n < capacity(size) / 2
        || base == 0
        || base % 16 != 0
    {
        return None;
    }
    let old = table.get(..size.checked_mul(9)?.checked_add(16)?)?;
    let buckets = if size == 1 { 4 } else { size.checked_mul(2)? };
    let bytes = buckets.checked_mul(9)?.checked_add(16)?;
    base.checked_add(bytes)?;
    let mut next = Vec::new();
    next.try_reserve_exact(bytes).ok()?;
    next.resize(buckets * 8, 0);
    next.resize(bytes, 255);
    let (indices, ctrl) = next.split_at_mut(buckets * 8);
    let mut moved = 0;
    for (slot, &tag) in old[size * 8..size * 9].iter().enumerate() {
        if tag >= 128 {
            continue;
        }
        let index = word(old, (size - 1 - slot) * 8);
        if index >= n {
            return None;
        }
        let hash = word(rows, index * 152 + 120);
        let dst = vacant(ctrl, buckets, hash)?;
        ctrl[dst] = (hash >> 57) as u8;
        ctrl[16 + (dst.wrapping_sub(16) & (buckets - 1))] = ctrl[dst];
        let start = (buckets - 1 - dst) * 8;
        indices[start..start + 8].copy_from_slice(&index.to_le_bytes());
        moved += 1;
    }
    if moved != n {
        return None;
    }
    ledger[0x78..0x80].copy_from_slice(&(base + buckets * 8).to_le_bytes());
    ledger[0x80..0x88].copy_from_slice(&(buckets - 1).to_le_bytes());
    ledger[0x88..0x90].copy_from_slice(&(capacity(buckets) - n).to_le_bytes());
    Some(next)
}

#[test]
fn rejects_invalid_row_and_nonallocating_path_without_writes() {
    let mut ledger = [0; 152];
    ledger[128] = 15;
    let mut table = vec![255; 160];
    table[128..135].fill(0);
    for n in [6, 7] {
        ledger[112] = n;
        ledger[144] = n;
        let before = (ledger, table.clone());
        assert_eq!(
            resize_index(&mut ledger, &[0; 152 * 7], &mut table, 4096),
            None
        );
        assert_eq!((ledger, &table), (before.0, &before.1));
    }
}

impl super::Movement {
    /// Debit or credit with optional index relocation and row growth.
    /// Supply valid detached allocations as for apply_indexed_growing.
    /// index_base is the synthetic result of allocation, used only if the
    /// chosen bucket requires resize. A deleted slot consumes no growth.
    /// Sparse reserve keeps the control address. None leaves storage intact
    /// even if a row allocation callback was consumed.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_resizing(
        self,
        ledger: &mut [u8],
        rows: &mut [u8],
        table: &mut Vec<u8>,
        nodes: &mut std::collections::BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
        index_base: usize,
        allocate_row: impl FnMut(usize) -> Option<u64>,
        overflow: impl FnOnce(i64, u64),
    ) -> Option<bool> {
        let (Self::Credit(key, _) | Self::Debit(key, _)) = self;
        ledger.get(..320)?;
        if word(ledger, 0x88) == 0 {
            let hash = super::amount::address_hash(
                [word(ledger, 0x98) as u64, word(ledger, 0xa0) as u64],
                &key,
            );
            if self.lookup_bucket(ledger, rows, table, hash)?.is_none() {
                // lookup_bucket validated mask and control extension.
                let size = word(ledger, 0x80) + 1;
                let ctrl = &table[size * 8..];
                let slot = vacant(ctrl, size, hash as usize)?;
                if ctrl[slot] & 1 != 0 {
                    let mut staged = [0; 320];
                    staged.copy_from_slice(&ledger[..320]);
                    let sparse = word(ledger, 0x90) < capacity(size) / 2;
                    let mut next = if sparse {
                        let mut pending = Vec::new();
                        pending.try_reserve_exact(table.len()).ok()?;
                        pending.extend_from_slice(table);
                        rehash_index(&mut staged, rows, &mut pending)?;
                        pending
                    } else {
                        resized(&mut staged, rows, table, index_base)?
                    };
                    let inserted = self.apply_indexed_growing(
                        &mut staged,
                        rows,
                        &mut next,
                        nodes,
                        spare,
                        allocate_row,
                        overflow,
                    )?;
                    ledger[..320].copy_from_slice(&staged);
                    if sparse {
                        table.copy_from_slice(&next);
                    } else {
                        *table = next;
                    }
                    return Some(inserted);
                }
            }
        }
        self.apply_indexed_growing(ledger, rows, table, nodes, spare, allocate_row, overflow)
    }
}

#[test]
fn failed_row_allocation_does_not_publish_staged_index() {
    let mut ledger = [0; 320];
    let mut table = vec![255; 25];
    let mut rows = [19; 152];
    let mut nodes = std::collections::BTreeMap::new();
    let before = (ledger, table.clone(), rows);
    let mut requests = vec![];
    assert_eq!(
        super::Movement::Debit([2; 20], 1).apply_resizing(
            &mut ledger,
            &mut rows,
            &mut table,
            &mut nodes,
            &[],
            4096,
            |size| {
                requests.push(size);
                None
            },
            |_, _| unreachable!()
        ),
        None
    );
    assert_eq!(requests, [152]);
    assert_eq!((ledger, table, rows), before);
}

/// Sparse branch of #115 reserve(index, 1, rows, len, 1). Supply a
/// zero-growth index with valid control mirrors and cached row hashes.
/// Success preserves the allocation and replenishes growth. Unsupported
/// layouts and dense tables leave both slices untouched.
pub fn rehash_index(ledger: &mut [u8], rows: &[u8], table: &mut [u8]) -> Option<()> {
    ledger.get(..0x98)?;
    let size = word(ledger, 0x80).checked_add(1)?;
    let n = word(ledger, 0x90);
    if size < 4
        || !size.is_power_of_two()
        || word(ledger, 0x88) != 0
        || n != word(ledger, 0x70)
        || n > rows.len() / 152
        || n >= capacity(size) / 2
    {
        return None;
    }
    let table = table.get_mut(..size.checked_mul(9)?.checked_add(16)?)?;
    let (indices, ctrl) = table.split_at_mut(size * 8);
    let mask = size - 1;
    let offset = |slot: usize| (mask - slot) * 8;
    let mut live = 0;
    for (slot, &tag) in ctrl[..size].iter().enumerate() {
        if tag < 128 {
            if word(indices, offset(slot)) >= n {
                return None;
            }
            live += 1;
        }
    }
    if live != n {
        return None;
    }

    // Pending entries are marked deleted until their final placement.
    for tag in &mut ctrl[..size.max(16)] {
        *tag = if *tag < 128 { 128 } else { 255 };
    }
    ctrl.copy_within(..size.min(16), size.max(16));
    let set_tag = |ctrl: &mut [u8], slot: usize, tag: u8| {
        ctrl[slot] = tag;
        ctrl[16 + (slot.wrapping_sub(16) & mask)] = tag;
    };
    for slot in 0..size {
        while ctrl[slot] == 128 {
            let src = offset(slot);
            let row = word(indices, src);
            let hash = word(rows, row * 152 + 120);
            // At least the current slot is pending.
            let dst = vacant(ctrl, size, hash).expect("pending bucket");
            let group = |i: usize| (i.wrapping_sub(hash) & mask) / 16;
            let tag = (hash >> 57) as u8;
            if group(slot) == group(dst) {
                set_tag(ctrl, slot, tag);
                break;
            }
            let empty = ctrl[dst] == 255;
            set_tag(ctrl, dst, tag);
            let dest = offset(dst);
            if empty {
                set_tag(ctrl, slot, 255);
                indices.copy_within(src..src + 8, dest);
            } else {
                // Process the displaced row at this slot on the next iteration.
                for i in 0..8 {
                    indices.swap(src + i, dest + i);
                }
            }
        }
    }
    ledger[0x88..0x90].copy_from_slice(&(capacity(size) - n).to_le_bytes());
    Some(())
}

#[test]
fn sparse_bad_index_preserves_tombstones() {
    let mut ledger = [0; 152];
    ledger[128] = 31;
    ledger[112] = 2;
    ledger[144] = 2;
    let mut table = [128; 304];
    table[256..258].fill(0);
    table[248..256].fill(0);
    let before = (ledger, table);
    assert_eq!(rehash_index(&mut ledger, &[0; 304], &mut table), None);
    assert_eq!((ledger, table), before);
}

impl super::Admitted<'_> {
    /// Apply the two packed balance movements at #115 [0x44aed88, 0x44aedfc).
    /// Supply valid detached storage with room for both writes. Sparse rehash
    /// is supported, but no fresh node, index or row allocation is supplied.
    /// An adapter stop names the unapplied movement. A completed debit and
    /// its aggregate store remain visible if credit cannot be represented.
    /// This stops before post-credit weight calculation.
    pub fn move_packed(
        self,
        ledger: &mut [u8],
        rows: &mut [u8],
        table: &mut Vec<u8>,
        nodes: &mut std::collections::BTreeMap<u64, Vec<u8>>,
        mut report: impl FnMut(super::LedgerEvent),
    ) -> Result<(), super::Movement> {
        use super::{LedgerEvent, Movement, SettlementEvent};
        let t = self.transfer();
        let units = t.delta as u64;
        for movement in [
            Movement::Debit(t.source, units),
            Movement::Credit(t.vault, units),
        ] {
            if ledger.len() < 0x4b0 {
                return Err(movement);
            }
            movement
                .apply_resizing(
                    ledger,
                    rows,
                    table,
                    nodes,
                    &[],
                    0,
                    |_| None,
                    |_, _| report(LedgerEvent::RowOverflow(movement)),
                )
                .ok_or(movement)?;
            let old = word(ledger, 0x4a8) as i64;
            let next = match movement {
                Movement::Debit(..) => old.checked_sub(t.delta).unwrap_or_else(|| {
                    report(LedgerEvent::Settlement(SettlementEvent::DebitOverflow));
                    i64::MIN
                }),
                Movement::Credit(..) => old.checked_add(t.delta).unwrap_or_else(|| {
                    report(LedgerEvent::Settlement(SettlementEvent::CreditOverflow));
                    i64::MAX
                }),
            };
            ledger[0x4a8..0x4b0].copy_from_slice(&next.to_le_bytes());
        }
        Ok(())
    }
}
