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
    *table = next;
    Some(bytes)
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
