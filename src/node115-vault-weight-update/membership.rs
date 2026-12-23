//! Packed ledger membership writes shared by #115 credit and debit.
use super::{MembershipSite, Movement};
use std::collections::BTreeMap;

fn count(node: &[u8]) -> usize {
    u16::from_le_bytes(node[0xe6..0xe8].try_into().unwrap()) as usize
}

fn insert_key(node: &mut [u8], slot: usize, key: &[u8; 20]) {
    let n = count(node);
    let start = 8 + slot * 20;
    node.copy_within(start..8 + 20 * n, start + 20);
    node[start..start + 20].copy_from_slice(key);
    node[0xe6..0xe8].copy_from_slice(&((n + 1) as u16).to_le_bytes());
}

impl Movement {
    /// Apply only the membership phase of an occupied balance movement.
    /// Requires a valid sorted tree and fresh, disjoint allocation addresses
    /// in order, backed by buffers in nodes. Returns false for a duplicate.
    /// None leaves storage unchanged (missing storage).
    pub fn insert_membership(
        self,
        ledger: &mut [u8],
        nodes: &mut BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
    ) -> Option<bool> {
        let site = self.membership_site(ledger, |p| nodes.get(&p).map(Vec::as_slice))?;
        let len = u64::from_le_bytes(ledger.get(0x138..0x140)?.try_into().ok()?);
        let (Self::Credit(key, _) | Self::Debit(key, _)) = self;
        let (leaf, slot) = match site {
            MembershipSite::Present => return Some(false),
            MembershipSite::Empty => {
                let addr = *spare.first().filter(|&&p| p != 0)?;
                let node = nodes.get_mut(&addr)?.get_mut(..0xe8)?;
                node[..8].fill(0);
                node[0xe6..].fill(0);
                ledger[0x128..0x130].copy_from_slice(&addr.to_le_bytes());
                ledger[0x130..0x138].fill(0);
                (addr, 0)
            }
            MembershipSite::Vacant { leaf, slot } => (leaf, slot),
        };
        let node = nodes.get_mut(&leaf)?;
        if count(node) == 11 {
            split_path(ledger, nodes, spare, leaf, slot, key)?;
        } else {
            insert_key(node, slot, &key);
        }
        ledger[0x138..0x140].copy_from_slice(&len.wrapping_add(1).to_le_bytes());
        Some(true)
    }
}

fn pointer(node: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(node[offset..offset + 8].try_into().unwrap())
}

fn attach(node: &mut [u8], parent: u64, index: usize) {
    node[..8].copy_from_slice(&parent.to_le_bytes());
    node[0xe4..0xe6].copy_from_slice(&(index as u16).to_le_bytes());
}

fn edge(node: &[u8], index: usize) -> u64 {
    pointer(node, 0xe8 + 8 * index)
}

fn repair(nodes: &mut BTreeMap<u64, Vec<u8>>, parent: u64, first: usize) {
    for index in first..=count(&nodes[&parent]) {
        let child = edge(&nodes[&parent], index);
        attach(nodes.get_mut(&child).unwrap(), parent, index);
    }
}

fn insert_branch(
    nodes: &mut BTreeMap<u64, Vec<u8>>,
    parent: u64,
    slot: usize,
    separator: &[u8; 20],
    right: u64,
) {
    let node = nodes.get_mut(&parent).unwrap();
    let end = 0xf0 + count(node) * 8;
    let start = 0xf0 + slot * 8;
    node.copy_within(start..end, start + 8);
    node[start..start + 8].copy_from_slice(&right.to_le_bytes());
    insert_key(node, slot, separator);
    repair(nodes, parent, slot + 1);
}

fn parent_slot(node: &[u8]) -> usize {
    u16::from_le_bytes(node[0xe4..0xe6].try_into().unwrap()) as usize
}

// Check the allocation sequence and all children whose backlinks may move
// before committing any write to the detached buffers.
fn check_path(nodes: &BTreeMap<u64, Vec<u8>>, spare: &[u64], mut child: u64) -> Option<()> {
    for (level, &fresh) in spare.iter().enumerate() {
        let size = if level == 0 { 232 } else { 328 };
        if fresh == 0
            || fresh == child
            || spare[..level].contains(&fresh)
            || nodes.get(&fresh)?.len() < size
        {
            return None;
        }
        let node = &nodes[&child];
        let parent = pointer(node, 0);
        if parent == 0 {
            let root = *spare.get(level + 1)?;
            return (root != 0
                && root != child
                && !spare[..=level].contains(&root)
                && nodes.get(&root)?.len() >= 328)
                .then_some(());
        }
        let branch = nodes.get(&parent)?.get(..328)?;
        let n = count(branch);
        let slot = parent_slot(node);
        if parent == fresh || slot > n || n > 11 || edge(branch, slot) != child {
            return None;
        }
        // A full parent moves the suffix starting just after its pivot.
        let first = if n == 11 { slot.min(pivot(slot)) } else { slot };
        for j in first + 1..=n {
            let sibling = edge(branch, j);
            if sibling == fresh || nodes.get(&sibling)?.len() < 232 {
                return None;
            }
        }
        if n < 11 {
            return Some(());
        }
        child = parent;
    }
    None
}

fn pivot(slot: usize) -> usize {
    match slot {
        0..=4 => 4,
        5 | 6 => 5,
        _ => 6,
    }
}

// 0x35064d3 and 0x35066db both promote an old key. Each internal
// suffix has one more edge than key. Preserve inactive bytes on the left.
fn split_path(
    ledger: &mut [u8],
    nodes: &mut BTreeMap<u64, Vec<u8>>,
    spare: &[u64],
    mut left: u64,
    mut slot: usize,
    mut key: [u8; 20],
) -> Option<()> {
    check_path(nodes, spare, left)?;
    let mut child = None;
    for (level, &right) in spare.iter().enumerate() {
        let node = &nodes[&left];
        let parent = pointer(node, 0);
        let index = parent_slot(node);
        let mid = pivot(slot);
        let at = 8 + mid * 20;
        let separator = node[at..at + 20].try_into().unwrap();
        let mut suffix = [0; 120];
        let bytes = (10 - mid) * 20;
        suffix[..bytes].copy_from_slice(&node[at + 20..0xe4]);
        let mut edges = [0; 56];
        let size = (11 - mid) * 8;
        if child.is_some() {
            edges[..size].copy_from_slice(&node[0xf0 + mid * 8..328]);
        }
        let sibling = nodes.get_mut(&right).unwrap();
        sibling[8..8 + bytes].copy_from_slice(&suffix[..bytes]);
        sibling[0xe6..0xe8].copy_from_slice(&((10 - mid) as u16).to_le_bytes());
        if child.is_some() {
            sibling[0xe8..0xe8 + size].copy_from_slice(&edges[..size]);
            repair(nodes, right, 0);
        }
        nodes.get_mut(&left).unwrap()[0xe6..0xe8].copy_from_slice(&(mid as u16).to_le_bytes());
        let (dst, gap) = if slot <= mid {
            (left, slot)
        } else {
            (right, slot - mid - 1)
        };
        if let Some(edge) = child {
            insert_branch(nodes, dst, gap, &key, edge);
        } else {
            insert_key(nodes.get_mut(&dst).unwrap(), gap, &key);
        }
        if parent == 0 {
            let root = spare[level + 1];
            let branch = nodes.get_mut(&root).unwrap();
            branch[..8].fill(0);
            branch[0xe6..0xe8].fill(0);
            branch[0xe8..0xf0].copy_from_slice(&left.to_le_bytes());
            attach(nodes.get_mut(&left).unwrap(), root, 0);
            insert_branch(nodes, root, 0, &separator, right);
            ledger[0x128..0x130].copy_from_slice(&root.to_le_bytes());
            ledger[0x130..0x138].copy_from_slice(&((level + 1) as u64).to_le_bytes());
            return Some(());
        }
        if count(&nodes[&parent]) < 11 {
            insert_branch(nodes, parent, index, &separator, right);
            return Some(());
        }
        left = parent;
        slot = index;
        key = separator;
        child = Some(right);
    }
    unreachable!("preflight verified capacity for the entire path")
}

impl Movement {
    /// Occupied branch of #115 0x4472ea0 / 0x447db40. The caller supplies
    /// the row slice at ledger+0x68 and the index from the lookup bucket.
    /// Returns whether membership grew. On signed overflow the observer
    /// receives the old balance and post-insertion length before writeback.
    /// None rejects invalid adapter inputs without applying the movement.
    pub fn apply_occupied(
        self,
        ledger: &mut [u8],
        rows: &mut [u8],
        index: usize,
        nodes: &mut BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
        overflow: impl FnOnce(i64, u64),
    ) -> Option<bool> {
        let (key, delta) = match self {
            Self::Debit(key, units) => (key, -i64::try_from(units).ok()?),
            Self::Credit(key, units) => (key, i64::try_from(units).ok()?),
        };
        ledger.get(..0x140)?;
        if index as u64 >= pointer(ledger, 0x70) {
            return None;
        }
        let row = rows.get_mut(index.checked_mul(152)?..)?.get_mut(..152)?;
        if row[128..148] != key {
            return None;
        }
        let inserted = self.insert_membership(ledger, nodes, spare)?;
        let old = pointer(row, 0x48) as i64;
        let balance = old.checked_add(delta).unwrap_or_else(|| {
            overflow(old, pointer(ledger, 0x138));
            old.saturating_add(delta)
        });
        row[0x48..0x50].copy_from_slice(&balance.to_le_bytes());
        Some(inserted)
    }
}

#[test]
fn invalid_occupied_inputs_do_not_create_membership() {
    let mut ledger = [0; 320];
    ledger[0x70] = 1;
    let mut rows = [0; 152];
    let mut nodes = BTreeMap::from([(1, vec![0xa5; 232])]);
    let before = (ledger, rows, nodes.clone());
    for (movement, index) in [
        (Movement::Credit([0; 20], 1 << 63), 0),
        (Movement::Debit([0; 20], u64::MAX), 0),
        (Movement::Debit([1; 20], 1), 0),
        (Movement::Credit([0; 20], 1), 1),
    ] {
        assert_eq!(
            movement.apply_occupied(
                &mut ledger,
                &mut rows,
                index,
                &mut nodes,
                &[1],
                |_, _| unreachable!()
            ),
            None
        );
        assert_eq!((ledger, rows, nodes.clone()), before);
    }
}

impl Movement {
    /// Probe the packed #115 ledger index at +0x78 (0x3ee6740).
    /// Supply the hash returned by the writer's hash helper and the allocation
    /// starting with the reverse u64 indices, followed by the control bytes
    /// including their 16-byte extension. Rows start at the detached +0x68 base.
    /// Some(Some((slot, row))) identifies an occupied bucket, Some(None) a miss.
    /// None rejects incomplete storage, an invalid candidate or a probe cycle.
    pub fn lookup_bucket(
        self,
        ledger: &[u8],
        rows: &[u8],
        table: &[u8],
        hash: u64,
    ) -> Option<Option<(usize, usize)>> {
        let (Self::Credit(key, _) | Self::Debit(key, _)) = self;
        ledger.get(..0x88)?;
        let mask = pointer(ledger, 0x80) as usize;
        let size = mask.checked_add(1)?;
        if !size.is_power_of_two() {
            return None;
        }
        let base = size.checked_mul(8)?;
        let controls = table.get(base..)?.get(..size + 16)?;
        let tag = (hash >> 57) as u8;
        let mut start = hash as usize & mask;
        // Triangular group offsets permute a power-of-two group count.
        for step in 1..=size.div_ceil(16) {
            let group = &controls[start..start + 16];
            for (lane, &byte) in group.iter().enumerate() {
                if byte != tag {
                    continue;
                }
                let slot = (start + lane) & mask;
                let index = pointer(table, base - (slot + 1) * 8);
                if index >= pointer(ledger, 0x70) {
                    return None;
                }
                let offset = (index as usize).checked_mul(152)?;
                if rows.get(offset..)?.get(128..148)? == key {
                    return Some(Some((slot, index as usize)));
                }
            }
            if group.contains(&0xff) {
                return Some(None);
            }
            start = (start + 16 * step) & mask;
        }
        None
    }
}

#[test]
fn reject_incomplete_or_nonterminating_index() {
    let mut ledger = [0; 136];
    let movement = Movement::Debit([0; 20], 0);
    let table = [0x80; 160];
    for (mask, len) in [(15, 160), (15, 159), (14, 160), (255, 160)] {
        ledger[128] = mask;
        assert_eq!(movement.lookup_bucket(&ledger, &[], &table[..len], 0), None);
    }
    ledger[128] = 15;
    assert_eq!(
        movement.lookup_bucket(&ledger, &[], &[0xff; 160], 0),
        Some(None)
    );
}

impl Movement {
    /// Occupied writer from entry, with the index allocation described by
    /// lookup_bucket. The two index seeds come from the ledger itself.
    /// None leaves the buffers unchanged, including on a miss (the target's
    /// vacant-row construction path is outside this adapter).
    pub fn apply_indexed_occupied(
        self,
        ledger: &mut [u8],
        rows: &mut [u8],
        table: &[u8],
        nodes: &mut BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
        overflow: impl FnOnce(i64, u64),
    ) -> Option<bool> {
        let (Self::Credit(key, units) | Self::Debit(key, units)) = self;
        i64::try_from(units).ok()?;
        ledger.get(..0x140)?;
        let seeds = [pointer(ledger, 0x98), pointer(ledger, 0xa0)];
        let hash = super::amount::address_hash(seeds, &key);
        let (_, index) = self.lookup_bucket(ledger, rows, table, hash)??;
        self.apply_occupied(ledger, rows, index, nodes, spare, overflow)
    }
}

/// First special control byte, including deleted slots skipped by lookup.
/// A short table can wrap a padding byte onto an occupied slot.
fn insertion_slot(ctrl: &[u8], mask: usize, hash: u64) -> Option<usize> {
    let mut start = hash as usize & mask;
    for step in 1..=(mask + 1).div_ceil(16) {
        if let Some(lane) = ctrl[start..start + 16].iter().position(|b| *b >= 128) {
            let slot = (start + lane) & mask;
            return if ctrl[slot] >= 128 {
                Some(slot)
            } else {
                ctrl[..=mask].iter().position(|b| *b >= 128)
            };
        }
        start = (start + 16 * step) & mask;
    }
    None
}

impl Movement {
    /// #115 indexed writer with spare row and index capacity on misses.
    /// Same detached storage as apply_indexed_occupied. None rejects invalid
    /// inputs or required allocation before mutation. Row padding is preserved.
    pub fn apply_indexed(
        self,
        ledger: &mut [u8],
        rows: &mut [u8],
        table: &mut [u8],
        nodes: &mut BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
        overflow: impl FnOnce(i64, u64),
    ) -> Option<bool> {
        self.apply_indexed_growing(ledger, rows, table, nodes, spare, |_| None, overflow)
    }

    /// As apply_indexed, with modeled row allocation at 0x3ec85fc.
    /// The callback maps a requested byte size to a synthetic base address
    /// or None on failure. Supply detached rows with the old prefix intact
    /// and room for the granted capacity. No index reallocation is modeled.
    /// Rejection leaves buffers unchanged, but may consume callback results.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_indexed_growing(
        self,
        ledger: &mut [u8],
        rows: &mut [u8],
        table: &mut [u8],
        nodes: &mut BTreeMap<u64, Vec<u8>>,
        spare: &[u64],
        mut allocate: impl FnMut(usize) -> Option<u64>,
        overflow: impl FnOnce(i64, u64),
    ) -> Option<bool> {
        let (Self::Credit(key, units) | Self::Debit(key, units)) = self;
        let amount = i64::try_from(units).ok()?;
        ledger.get(..0x140)?;
        let hash =
            super::amount::address_hash([pointer(ledger, 0x98), pointer(ledger, 0xa0)], &key);
        if let Some((_, index)) = self.lookup_bucket(ledger, rows, table, hash)? {
            return self.apply_occupied(ledger, rows, index, nodes, spare, overflow);
        }
        let n = pointer(ledger, 0x70);
        if n != pointer(ledger, 0x90) || n > pointer(ledger, 0x60) {
            return None;
        }
        let storage = rows.len();
        let row = rows
            .get_mut((n as usize).checked_mul(152)?..)?
            .get_mut(..152)?;
        let mask = pointer(ledger, 0x80) as usize;
        let (indices, ctrl) = table.split_at_mut((mask + 1) * 8);
        let slot = insertion_slot(ctrl, mask, hash)?;
        let growth = pointer(ledger, 0x88).checked_sub(u64::from(ctrl[slot] & 1))?;
        let growth_result = if n == pointer(ledger, 0x60) {
            let len = n as usize;
            let limit = (isize::MAX as usize) / 152;
            if len >= limit {
                return None;
            }
            let preferred = (2 * len).min(limit);
            let mut request = |count: usize| {
                allocate(count * 152)
                    .filter(|&addr| addr != 0)
                    .map(|addr| (count, addr))
            };
            let result = (preferred > len + 1)
                .then(|| request(preferred))
                .flatten()
                .or_else(|| request(len + 1))?;
            if result.0 * 152 > storage {
                return None;
            }
            Some(result)
        } else {
            None
        };
        let inserted = self.insert_membership(ledger, nodes, spare)?;

        if let Some((capacity, base)) = growth_result {
            ledger[0x60..0x68].copy_from_slice(&capacity.to_le_bytes());
            ledger[0x68..0x70].copy_from_slice(&base.to_le_bytes());
        }
        let offset = (mask - slot) * 8;
        indices[offset..offset + 8].copy_from_slice(&n.to_le_bytes());
        let tag = (hash >> 57) as u8;
        ctrl[slot] = tag;
        ctrl[(slot.wrapping_sub(16) & mask) + 16] = tag;
        ledger[0x88..0x90].copy_from_slice(&growth.to_le_bytes());
        for start in [0x70, 0x90] {
            ledger[start..start + 8].copy_from_slice(&(n + 1).to_le_bytes());
        }

        // 0x4717ed0 constructs 116 defined bytes before hash and address.
        row[..116].fill(0);
        row[8] = 8;
        row[48] = 8;
        row[104..112].copy_from_slice(&0xf6401au64.to_le_bytes());
        row[120..128].copy_from_slice(&hash.to_le_bytes());
        row[128..148].copy_from_slice(&key);
        let balance = match self {
            Self::Credit(..) => amount,
            Self::Debit(..) => -amount,
        };
        row[72..80].copy_from_slice(&balance.to_le_bytes());
        Some(inserted)
    }
}

#[test]
fn vacant_writer_preflights_storage() {
    let mut ledger = [0u8; 320];
    ledger[96] = 1;
    ledger[128] = 7;
    let mut rows = [17; 152];
    let mut table = [255; 88];
    let mut nodes = BTreeMap::from([(42, vec![0; 232])]);
    let movement = Movement::Debit([3; 20], 1);
    for (growth, len, spare) in [(0, 152, &[42][..]), (1, 151, &[42]), (1, 152, &[])] {
        ledger[136] = growth;
        let before = (ledger, rows, table, nodes.clone());
        assert_eq!(
            movement.apply_indexed(
                &mut ledger,
                &mut rows[..len],
                &mut table,
                &mut nodes,
                spare,
                |_, _| unreachable!()
            ),
            None
        );
        assert_eq!((ledger, rows, table, nodes.clone()), before);
    }
}
