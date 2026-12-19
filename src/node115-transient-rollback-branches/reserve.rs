//! #115 outer address table reserve at 0x5be16e0.
use super::{
    Guard,
    compact::{available, write_tag},
    release::{SizedRelease, slot_release},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Plan {
    Ready,
    Compact,
    Grow { buckets: usize, bytes: usize },
    Overflow,
}

/// Mask zero denotes an unallocated table. Inputs describe a valid table.
pub fn plan(mask: usize, items: usize, growth_left: usize, additional: usize) -> Plan {
    if additional <= growth_left {
        return Plan::Ready;
    }
    let Some(required) = items.checked_add(additional) else {
        return Plan::Overflow;
    };
    let capacity = if mask < 8 {
        mask
    } else {
        let Some(buckets) = mask.checked_add(1) else {
            return Plan::Overflow;
        };
        buckets / 8 * 7
    };
    if required <= capacity / 2 {
        return Plan::Compact;
    }
    let wanted = required.max(capacity + 1);
    let buckets = match wanted {
        0..=3 => 4,
        4..=7 => 8,
        8..=14 => 16,
        _ => {
            let Some(scaled) = wanted.checked_mul(8) else {
                return Plan::Overflow;
            };
            (scaled / 7).next_power_of_two()
        }
    };
    let Some(bytes) = buckets.checked_mul(65).and_then(|s| s.checked_add(16)) else {
        return Plan::Overflow;
    };
    if bytes > isize::MAX as usize - 15 {
        return Plan::Overflow;
    }
    Plan::Grow { buckets, bytes }
}

/// A caller-supplied allocation image. Rows are indexed in reverse memory
/// order, with control the opaque address immediately above the last byte.
pub struct Image<'a> {
    pub control: usize,
    pub rows: &'a mut [[u8; 64]],
    pub guard: Guard<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Failure<E> {
    Overflow,
    Allocation { bytes: usize, alignment: usize },
    Hash(E),
}

impl<'a> Image<'a> {
    /// The allocator supplies initialized storage for simulation. Swap table
    /// ownership only after all hashes succeed. No process pointers are freed.
    pub fn reserve<E>(
        &mut self,
        additional: usize,
        mut hash: impl FnMut(&[u8; 64]) -> Result<u64, E>,
        allocate: impl FnOnce(usize, usize) -> Option<Image<'a>>,
        mut release: impl FnMut(SizedRelease),
    ) -> Result<(), Failure<E>> {
        let mask = self.rows.len().saturating_sub(1);
        let (buckets, bytes) =
            match plan(mask, self.guard.items, self.guard.growth_left, additional) {
                Plan::Ready => return Ok(()),
                Plan::Compact => {
                    return self
                        .guard
                        .compact(self.rows, hash, Some(&mut release))
                        .map_err(Failure::Hash);
                }
                Plan::Overflow => return Err(Failure::Overflow),
                Plan::Grow { buckets, bytes } => (buckets, bytes),
            };
        let mut next = allocate(buckets, bytes).ok_or(Failure::Allocation {
            bytes,
            alignment: 16,
        })?;
        assert_eq!(next.rows.len(), buckets);
        assert_eq!(next.guard.controls.len(), buckets + 16);
        next.guard.controls.fill(255);
        let mut live = self.guard.controls[..self.rows.len()]
            .iter()
            .enumerate()
            .filter(|&(_, tag)| *tag < 128)
            .map(|(i, _)| i);
        for _ in 0..self.guard.items {
            let row = &self.rows[live.next().expect("missing occupied row")];
            let h = match hash(row) {
                Ok(h) => h,
                Err(err) => {
                    release(slot_release(next.control, buckets - 1).unwrap());
                    return Err(Failure::Hash(err));
                }
            };
            let pos = available(next.guard.controls, buckets - 1, h as usize & (buckets - 1));
            write_tag(next.guard.controls, buckets - 1, pos, (h >> 57) as u8);
            next.rows[pos] = *row;
        }
        next.guard.items = self.guard.items;
        next.guard.recount(buckets - 1);
        let old = core::mem::replace(self, next);
        if let Some(request) = slot_release(old.control, mask) {
            release(request)
        }
        Ok(())
    }
}

/// Outer table word at +32 and the first word of initialized shared storage.
/// The remaining shared words are unused for a 20-byte key.
#[derive(Clone, Copy)]
pub struct AddressSeeds {
    pub table: u64,
    pub shared: u64,
}

fn fold(x: u64, y: u64) -> u64 {
    let product = u128::from(x) * u128::from(y);
    (product ^ (product >> 64)) as u64
}

impl AddressSeeds {
    /// Fresh writer at 0x5be195a followed by finish, also inline at 0x5be1e7e.
    pub fn hash(self, address: &[u8; 20]) -> u64 {
        let a = u64::from_le_bytes(address[..8].try_into().unwrap());
        let b = u64::from_le_bytes(address[8..16].try_into().unwrap());
        let tail = u32::from_le_bytes(address[16..].try_into().unwrap());
        let state = fold(a ^ self.table, b ^ self.shared);
        fold(state ^ u64::from(tail), self.shared)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Entry {
    Present { index: usize },
    Reserved { hash: u64, address: [u8; 20] },
}

impl<'a> Image<'a> {
    /// #115 0x5be1e70. Valid table with mirrored controls and at least one
    /// empty bucket, or zero rows for the unallocated sentinel.
    pub fn find_address(&self, address: &[u8; 20], hash: u64) -> Option<usize> {
        self.find_key(address, hash)
    }

    fn find_key(&self, key: &[u8], hash: u64) -> Option<usize> {
        let mask = self.rows.len().checked_sub(1)?;
        let mut start = hash as usize & mask;
        let mut stride = 0;
        loop {
            let group = &self.guard.controls[start..start + 16];
            for (lane, &tag) in group.iter().enumerate() {
                if tag == (hash >> 57) as u8 {
                    let index = (start + lane) & mask;
                    if self.rows[index].starts_with(key) {
                        return Some(index);
                    }
                }
            }
            if group.contains(&255) {
                return None;
            }
            stride += 16;
            start = (start + stride) & mask;
        }
    }

    /// A hit bypasses reserve even with no growth left. A miss keeps the
    /// requested hash across migration. Expose allocation failure to the model
    /// in place of entering the infallible caller's failure handler.
    pub fn address_entry(
        &mut self,
        seeds: AddressSeeds,
        address: [u8; 20],
        allocate: impl FnOnce(usize, usize) -> Option<Image<'a>>,
        release: impl FnMut(SizedRelease),
    ) -> Result<Entry, Failure<core::convert::Infallible>> {
        let hash = seeds.hash(&address);
        if let Some(index) = self.find_address(&address, hash) {
            return Ok(Entry::Present { index });
        }
        self.reserve(
            1,
            |row| Ok(seeds.hash(row[..20].try_into().unwrap())),
            allocate,
            release,
        )?;
        Ok(Entry::Reserved { hash, address })
    }
}

const EMPTY_CONTROL_VA: u64 = 0x450150;

/// Synthetic process values for the initialized shared-seed path.
/// All addresses are opaque. No host TLS or stack pointer is accessed.
pub struct RestoreState {
    pub seeds: AddressSeeds,
    pub table_address: u64,
    pub stack_address: u64,
    pub tls_word: u64,
    pub load_bias: u64,
}

/// The three input arguments to the inner insert at 0x5be3a2c.
pub struct SlotWrite<'image, 'journal> {
    pub header: &'image mut [u8; 40],
    pub key: &'journal [u8; 32],
    pub value: &'journal [u8; 32],
}

impl<'a> Image<'a> {
    /// From the decoded tag-10 journal to the inner insert. Zero values
    /// belong to the separate erase branch and return None without lookup.
    pub fn prepare_restore<'image, 'journal>(
        &'image mut self,
        state: &mut RestoreState,
        record: &'journal crate::Journal,
        allocate: impl FnOnce(usize, usize) -> Option<Image<'a>>,
        release: impl FnMut(SizedRelease),
    ) -> Result<Option<SlotWrite<'image, 'journal>>, Failure<core::convert::Infallible>> {
        if record.old == [0; 32] {
            return Ok(None);
        }
        let index = match self.address_entry(state.seeds, record.address, allocate, release)? {
            Entry::Present { index } => index,
            Entry::Reserved { hash, address } => {
                state.tls_word = fold(state.tls_word ^ 0x13198a2e03707344, state.stack_address);
                let inner_seed = fold(state.tls_word, 0xa4093822299f31d0);
                let mask = self.rows.len() - 1;
                let index = available(self.guard.controls, mask, hash as usize & mask);
                let previous = self.guard.controls[index];
                write_tag(self.guard.controls, mask, index, (hash >> 57) as u8);
                self.guard.growth_left -= usize::from(previous & 1);
                let row = &mut self.rows[index];
                row[..20].copy_from_slice(&address);
                // The two vector loads at 0x5be38e8 start four bytes before
                // the empty header, retaining the low word of the result pointer.
                row[20..24].copy_from_slice(&state.table_address.to_le_bytes()[..4]);
                let sentinel = state.load_bias.wrapping_add(EMPTY_CONTROL_VA);
                row[24..32].copy_from_slice(&sentinel.to_le_bytes());
                row[32..56].fill(0);
                row[56..].copy_from_slice(&inner_seed.to_le_bytes());
                self.guard.items += 1;
                index
            }
        };
        Ok(Some(SlotWrite {
            header: (&mut self.rows[index][24..]).try_into().unwrap(),
            key: &record.key,
            value: &record.old,
        }))
    }
}

fn slot_hash(key: &[u8; 32], seed: u64, shared: u64) -> u64 {
    let lane = |i: usize| u64::from_le_bytes(key[i..i + 8].try_into().unwrap());
    let first = fold(lane(0) ^ seed, lane(8) ^ shared);
    fold(first ^ lane(16), shared ^ lane(24))
}

impl Image<'_> {
    fn slot_header(&self) -> [u8; 32] {
        let words = [
            self.control,
            self.rows.len().saturating_sub(1),
            self.guard.growth_left,
            self.guard.items,
        ];
        let mut header = [0; 32];
        for (dst, word) in header.chunks_exact_mut(8).zip(words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        header
    }
}

impl SlotWrite<'_, '_> {
    /// #115 0x5be1fd0. Supply the valid inner allocation named by the
    /// journal handoff (zero rows and the relocated sentinel on first use).
    /// Reserve precedes even a hit. On allocation failure the outer row
    /// already exists, but the inner allocation and header remain unchanged.
    pub fn insert<'a>(
        self,
        slots: &mut Image<'a>,
        shared: u64,
        allocate: impl FnOnce(usize, usize) -> Option<Image<'a>>,
        release: impl FnMut(SizedRelease),
    ) -> Result<Option<crate::Word>, Failure<core::convert::Infallible>> {
        assert_eq!(self.header[..32], slots.slot_header());
        let seed = u64::from_le_bytes(self.header[32..].try_into().unwrap());
        let hash = slot_hash(self.key, seed, shared);
        // Same layout and probing as addresses. The infallible hash means
        // the address-only unwind destructor cannot run on slot payloads.
        slots.reserve(
            1,
            |row| Ok(slot_hash(row[..32].try_into().unwrap(), seed, shared)),
            allocate,
            release,
        )?;
        let previous = if let Some(index) = slots.find_key(self.key, hash) {
            let value = &mut slots.rows[index][32..];
            let displaced = (&*value).try_into().unwrap();
            value.copy_from_slice(self.value);
            Some(displaced)
        } else {
            let mask = slots.rows.len() - 1;
            let index = available(slots.guard.controls, mask, hash as usize & mask);
            slots.guard.growth_left -= usize::from(slots.guard.controls[index] & 1);
            write_tag(slots.guard.controls, mask, index, (hash >> 57) as u8);
            slots.guard.items += 1;
            slots.rows[index][..32].copy_from_slice(self.key);
            slots.rows[index][32..].copy_from_slice(self.value);
            None
        };
        self.header[..32].copy_from_slice(&slots.slot_header());
        Ok(previous)
    }
}

impl Image<'_> {
    /// #115 0x5be3a0c. For a decoded zero-old record, return the value
    /// projected by 0x5be3340. A missing address needs no inner image.
    /// On a hit supply the valid allocation named by that address row.
    pub fn erase_zero(
        &mut self,
        seeds: AddressSeeds,
        record: &crate::Journal,
        slots: &mut Image<'_>,
    ) -> Option<crate::Word> {
        assert_eq!(record.old, [0; 32]);
        let address = self.find_address(&record.address, seeds.hash(&record.address))?;
        self.erase_at(address, seeds, record, slots)
    }

    fn erase_at(
        &mut self,
        address: usize,
        seeds: AddressSeeds,
        record: &crate::Journal,
        slots: &mut Image<'_>,
    ) -> Option<crate::Word> {
        let header = &mut self.rows[address][24..];
        assert_eq!(header[..32], slots.slot_header());
        let seed = u64::from_le_bytes(header[32..].try_into().unwrap());
        let hash = slot_hash(&record.key, seed, seeds.shared);
        let index = slots.find_key(&record.key, hash)?;
        let mut growth = slots.guard.growth_left as u64;
        let mut items = slots.guard.items as u64;
        crate::erase_controls(
            slots.guard.controls,
            slots.rows.len() - 1,
            index,
            &mut growth,
            &mut items,
        )
        .expect("occupied slot in a valid allocation");
        slots.guard.growth_left = growth as usize;
        slots.guard.items = items as usize;
        header[..32].copy_from_slice(&slots.slot_header());
        // Only controls and counters change. Even the last erase leaves
        // the allocation and address in place for a subsequent restore.
        Some(slots.rows[index][32..].try_into().unwrap())
    }
}

/// Live inner allocations keyed by the control pointer at outer row +24.
/// The map models pointer resolution, not a second native index. The allocator
/// must return unique, non-sentinel controls while allocations are live.
pub struct TransientImages<'a> {
    pub outer: Image<'a>,
    pub inner: alloc::collections::BTreeMap<usize, Image<'a>>,
}

impl<'a> TransientImages<'a> {
    /// Apply one decoded tag-10 entry with a present context. The owner
    /// discards both helper results. Allocation failures are exposed only
    /// for simulation, retaining any already committed outer mutation.
    pub fn apply(
        &mut self,
        state: &mut RestoreState,
        record: &crate::Journal,
        mut allocate: impl FnMut(usize, usize) -> Option<Image<'a>>,
        mut release: impl FnMut(SizedRelease),
    ) -> Result<(), Failure<core::convert::Infallible>> {
        let sentinel = state.load_bias.wrapping_add(EMPTY_CONTROL_VA) as usize;
        if record.old == [0; 32] {
            let Some(i) = self
                .outer
                .find_address(&record.address, state.seeds.hash(&record.address))
            else {
                return Ok(());
            };
            let control = usize::from_le_bytes(self.outer.rows[i][24..32].try_into().unwrap());
            if control != sentinel {
                let slots = self.inner.get_mut(&control).expect("live inner table");
                self.outer.erase_at(i, state.seeds, record, slots);
            }
            return Ok(());
        }

        let write = self
            .outer
            .prepare_restore(state, record, &mut allocate, &mut release)?
            .expect("nonzero old value");
        let control = usize::from_le_bytes(write.header[..8].try_into().unwrap());
        let mut slots = if control == sentinel {
            Image {
                control,
                rows: &mut [],
                guard: Guard {
                    controls: &mut [],
                    growth_left: 0,
                    items: 0,
                },
            }
        } else {
            self.inner.remove(&control).expect("live inner table")
        };
        let result = write.insert(&mut slots, state.seeds.shared, allocate, release);
        if slots.control != sentinel {
            assert!(self.inner.insert(slots.control, slots).is_none());
        }
        result.map(|_| ())
    }
}

/// Journal suffix of #115 0x29710e0 after the independent log cuts.
/// Records hold the initialized backing store. Length is the logical
/// journal length at +0x28 and cutoff is checkpoint word one.
pub struct JournalImage<'r> {
    pub records: &'r [[u8; 88]],
    pub length: usize,
    pub spec: u8,
}

impl JournalImage<'_> {
    /// A valid caller supplies the transient context at +0xf0. Dispatch
    /// other arms through the account callback with the native spec flag.
    /// On a simulated failure the cut and newer updates remain visible.
    pub fn revert<'a, E>(
        &mut self,
        cutoff: usize,
        transient: &mut TransientImages<'a>,
        state: &mut RestoreState,
        mut allocate: impl FnMut(usize, usize) -> Option<Image<'a>>,
        mut release: impl FnMut(SizedRelease),
        mut other: impl FnMut(&[u8; 88], bool) -> Result<(), E>,
    ) -> Result<(), RevertError<E>> {
        if cutoff >= self.length {
            return Ok(());
        }
        let removed = &self.records[cutoff..self.length];
        self.length = cutoff;
        for raw in removed.iter().rev() {
            if raw[0] == 12 {
                break;
            }
            if let Some(record) = crate::Journal::decode(raw) {
                transient
                    .apply(state, &record, &mut allocate, &mut release)
                    .map_err(RevertError::Transient)?;
            } else {
                other(raw, self.spec >= 3).map_err(RevertError::Other)?;
            }
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum RevertError<E> {
    Transient(Failure<core::convert::Infallible>),
    Other(E),
}

/// Logical fields used by the caller at 0x29710e0. The log backing
/// remains available for inspection after its logical length is cut.
pub struct CheckpointOwner<'r> {
    pub depth: usize,
    pub logs: &'r [[usize; 10]],
    pub log_len: usize,
    pub secondary_len: usize,
    pub journal: JournalImage<'r>,
}

/// An indirect call to table slot +32. Tail addresses are represented
/// by the row index and its inline words, never dereferenced.
#[derive(Debug, PartialEq, Eq)]
pub struct LogDrop<'a> {
    pub index: usize,
    pub table: usize,
    pub data: usize,
    pub length: usize,
    pub tail: &'a [usize],
}

#[derive(Debug, PartialEq, Eq)]
pub enum CheckpointError<E> {
    Log(E),
    DoubleFault(E, E),
    Journal(RevertError<E>),
}

impl CheckpointOwner<'_> {
    /// Valid backing lengths and infallible sized releases are required.
    /// Callback errors stand for unwinding. A second failure during log
    /// cleanup stops traversal at the target's exceptional call boundary.
    pub fn revert_checkpoint<'a, E>(
        &mut self,
        [logs, journal, secondary]: [usize; 3],
        (transient, state): (&mut TransientImages<'a>, &mut RestoreState),
        allocate: impl FnMut(usize, usize) -> Option<Image<'a>>,
        mut release: impl FnMut(SizedRelease),
        mut drop_log: impl FnMut(LogDrop<'_>) -> Result<(), E>,
        other: impl FnMut(&[u8; 88], bool) -> Result<(), E>,
    ) -> Result<(), CheckpointError<E>> {
        self.depth = self.depth.saturating_sub(1);
        let end = self.log_len;
        self.log_len = end.min(logs);
        let mut pending = None;
        for index in self.log_len..end {
            let row = &self.logs[index];
            if row[0] != 0 {
                release(SizedRelease {
                    base: row[1],
                    bytes: row[0].wrapping_mul(32),
                    flags: 0,
                });
            }
            if let Err(err) = drop_log(LogDrop {
                index,
                table: row[3],
                data: row[4],
                length: row[5],
                tail: &row[6..],
            }) {
                if let Some(first) = pending {
                    return Err(CheckpointError::DoubleFault(first, err));
                }
                pending = Some(err);
            }
        }
        if let Some(err) = pending {
            return Err(CheckpointError::Log(err));
        }
        self.secondary_len = self.secondary_len.min(secondary);
        self.journal
            .revert(journal, transient, state, allocate, release, other)
            .map_err(CheckpointError::Journal)
    }
}

pub mod frame {
    //! Selected first-frame paths in #115 0x29837a0.
    use super::{
        CheckpointError, CheckpointOwner, Image, LogDrop, RestoreState, SizedRelease,
        TransientImages,
    };

    pub struct Frame<'a, 'r> {
        pub owner: &'a mut CheckpointOwner<'r>,
        saved: [usize; 3],
    }

    impl<'r> CheckpointOwner<'r> {
        /// At 0x2983f54, after admission. None projects the overflow edge.
        pub fn enter_frame(&mut self) -> Option<Frame<'_, 'r>> {
            let saved = [self.log_len, self.journal.length, self.secondary_len];
            self.depth = self.depth.checked_add(1)?;
            Some(Frame { owner: self, saved })
        }
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum ProviderExit {
        Continue,
        Special,
        // Descriptor at the join at 0x2984abf.
        Commit([usize; 3]),
        Revert([usize; 3]),
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum FrameError<E> {
        ShortLogs,
        Collect(E),
        Revert(CheckpointError<E>),
    }

    /// Storage and callbacks shared by first-frame rollback sites.
    pub struct Undo<'a, 'b, A, R, D, O> {
        pub images: &'b mut TransientImages<'a>,
        pub state: &'b mut RestoreState,
        pub allocate: A,
        pub release: R,
        pub drop_log: D,
        pub other: O,
    }

    impl Frame<'_, '_> {
        /// Zero and 0x38 stop at their separate continuations. The collect
        /// hook includes replacement of the initially empty descriptor.
        pub fn provider<'a, E>(
            self,
            status: u8,
            collect: impl FnOnce(&[[usize; 10]]) -> Result<[usize; 3], E>,
            undo: Undo<
                'a,
                '_,
                impl FnMut(usize, usize) -> Option<Image<'a>>,
                impl FnMut(SizedRelease),
                impl FnMut(LogDrop<'_>) -> Result<(), E>,
                impl FnMut(&[u8; 88], bool) -> Result<(), E>,
            >,
        ) -> Result<ProviderExit, FrameError<E>> {
            match status {
                0 => Ok(ProviderExit::Continue),
                0x38 => Ok(ProviderExit::Special),
                1..=4 => {
                    self.owner.depth = self.owner.depth.saturating_sub(1);
                    Ok(ProviderExit::Commit([0, 8, 0]))
                }
                _ => {
                    if self.owner.log_len < self.saved[0] {
                        return Err(FrameError::ShortLogs);
                    }
                    let suffix = &self.owner.logs[self.saved[0]..self.owner.log_len];
                    let descriptor = collect(suffix).map_err(FrameError::Collect)?;
                    self.owner
                        .revert_checkpoint(
                            self.saved,
                            (undo.images, undo.state),
                            undo.allocate,
                            undo.release,
                            undo.drop_log,
                            undo.other,
                        )
                        .map_err(FrameError::Revert)?;
                    Ok(ProviderExit::Revert(descriptor))
                }
            }
        }
    }
    /// Selected fields of a resolved 168-byte account row.
    pub struct Account {
        pub address: crate::Address,
        pub balance: [u64; 4],
        pub flags: u8,
    }

    #[derive(Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Transfer {
        Insufficient = 0,
        Overflow = 1,
        Proceed = 3,
    }

    #[derive(Debug, PartialEq, Eq)]
    pub enum AccountFault {
        Missing(crate::Address),
        Unsupported(u8),
    }

    /// Account projection of the 0x5be3400 callback. Supply unique resolved
    /// rows. A missing key projects the native failure edge at that lookup.
    pub fn revert_account(
        accounts: &mut [&mut Account],
        row: &[u8; 88],
        modern: bool,
    ) -> Result<(), AccountFault> {
        fn lookup<'a>(
            accounts: &'a mut [&mut Account],
            key: crate::Address,
        ) -> Result<&'a mut Account, AccountFault> {
            accounts
                .iter_mut()
                .find(|a| a.address == key)
                .map(|a| &mut **a)
                .ok_or(AccountFault::Missing(key))
        }
        // Tag 1 has an extra mode byte before the two keys.
        let start = if row[0] == 1 { 2 } else { 1 };
        let first: crate::Address = row[start..start + 20].try_into().unwrap();
        match row[0] {
            2 => {
                if !(modern && first[..19] == [0; 19] && first[19] == 3) {
                    lookup(accounts, first)?.flags &= !4;
                }
            }
            0 => lookup(accounts, first)?.flags |= 0x10,
            3 => {
                let account = lookup(accounts, first)?;
                for (out, bytes) in account.balance.iter_mut().zip(row[24..56].chunks_exact(8)) {
                    *out = u64::from_le_bytes(bytes.try_into().unwrap());
                }
            }
            1 | 4 => {
                let second = row[start + 20..start + 40].try_into().unwrap();
                let amount = core::array::from_fn(|i| {
                    let offset = 48 + i * 8;
                    u64::from_le_bytes(row[offset..offset + 8].try_into().unwrap())
                });
                // Both arithmetic chains discard the final carry. The first
                // write is visible even if the second lookup fails.
                let from = lookup(accounts, first)?;
                if row[0] == 1 {
                    from.flags &= match row[1] {
                        0 => 0xbd,
                        1 => 0xbf,
                        _ => 0xff,
                    };
                }
                from.balance = arithmetic(from.balance, amount, false).0;
                // Only tag 1 tests identity before the shared subtract tail.
                if row[0] == 1 && first == second {
                    return Ok(());
                }
                let to = lookup(accounts, second)?;
                to.balance = arithmetic(to.balance, amount, true).0;
            }
            tag => return Err(AccountFault::Unsupported(tag)),
        }
        Ok(())
    }

    fn adjust(balance: [u64; 4], amount: [u64; 4], debit: bool) -> Option<[u64; 4]> {
        let (result, carry) = arithmetic(balance, amount, debit);
        (!carry).then_some(result)
    }

    fn arithmetic(balance: [u64; 4], amount: [u64; 4], debit: bool) -> ([u64; 4], bool) {
        let op = if debit {
            u64::overflowing_sub
        } else {
            u64::overflowing_add
        };
        let mut carry = false;
        let result = core::array::from_fn(|i| {
            let (partial, first) = op(balance[i], amount[i]);
            let (word, second) = op(partial, u64::from(carry));
            carry = first || second;
            word
        });
        (result, carry)
    }

    fn touch(account: &mut Account, rows: &mut [[u8; 88]], len: &mut usize) {
        if account.flags & 4 == 0 {
            let row = &mut rows[*len];
            row[0] = 2;
            row[1..21].copy_from_slice(&account.address);
            *len += 1;
            account.flags |= 4;
        }
    }

    impl<'r> Frame<'_, 'r> {
        /// Selected 0x2970750 helper with successful lookups and growth.
        /// Supply replacement backing with room for three more rows. Padding
        /// outside semantic fields is opaque. For equal keys only from is read
        /// for the balance. Account reversal remains the caller's callback.
        pub fn transfer(
            &mut self,
            from: &mut Account,
            to: &mut Account,
            amount: [u64; 4],
            rows: &'r mut [[u8; 88]],
        ) -> Transfer {
            let journal = &mut self.owner.journal;
            if from.address == to.address {
                return if adjust(from.balance, amount, true).is_some() {
                    Transfer::Proceed
                } else {
                    Transfer::Insufficient
                };
            }
            let mut len = journal.length;
            assert!(rows.len().saturating_sub(len) >= 3);
            rows[..len].copy_from_slice(&journal.records[..len]);
            let status = if amount == [0; 4] {
                touch(to, rows, &mut len);
                Transfer::Proceed
            } else {
                touch(from, rows, &mut len);
                if let Some(debit) = adjust(from.balance, amount, true) {
                    touch(to, rows, &mut len);
                    if let Some(credit) = adjust(to.balance, amount, false) {
                        from.balance = debit;
                        to.balance = credit;
                        let row = &mut rows[len];
                        row[0] = 4;
                        row[1..21].copy_from_slice(&from.address);
                        row[21..41].copy_from_slice(&to.address);
                        for (word, out) in amount.iter().zip(row[48..80].chunks_exact_mut(8)) {
                            out.copy_from_slice(&word.to_le_bytes());
                        }
                        len += 1;
                        Transfer::Proceed
                    } else {
                        Transfer::Overflow
                    }
                } else {
                    Transfer::Insufficient
                }
            };
            journal.records = rows;
            journal.length = len;
            status
        }

        /// The early failure path has no provider log collection. The inner
        /// result contains either the live frame or the translated status byte.
        pub fn finish_transfer<'a, E>(
            self,
            status: Transfer,
            undo: Undo<
                'a,
                '_,
                impl FnMut(usize, usize) -> Option<Image<'a>>,
                impl FnMut(SizedRelease),
                impl FnMut(LogDrop<'_>) -> Result<(), E>,
                impl FnMut(&[u8; 88], bool) -> Result<(), E>,
            >,
        ) -> Result<Result<Self, u8>, CheckpointError<E>> {
            let translated = match status {
                Transfer::Proceed => return Ok(Ok(self)),
                Transfer::Insufficient => 0x12,
                Transfer::Overflow => 0x30,
            };
            self.owner.revert_checkpoint(
                self.saved,
                (undo.images, undo.state),
                undo.allocate,
                undo.release,
                undo.drop_log,
                undo.other,
            )?;
            Ok(Err(translated))
        }
    }
}
