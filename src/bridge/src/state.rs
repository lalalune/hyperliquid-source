//! Node #115 `l1/src/bridge2.rs` state metadata and withdrawal mutation bridge.
//!
//! Grounded in `bridge-state-serializer-115` (15 serialized members across
//! `0x291e600`, `0x44d2370`, `0x5afb950`) and `RE-005-node115-bridge-request-mutation`
//! (`0x44d83f0`, panic diagnostic `"bridge2 withdrawal balance bug"` at
//! `l1/src/bridge2.rs:145:95` and `147:68`).

/// Number of serialized members in the node #115 `Bridge2` state struct
/// (`bridge-state-serializer-115`, `edx = 0xf`).
pub const BRIDGE2_SERIALIZED_FIELD_COUNT: usize = 15;

/// Named keys directly observed in the node #115 `Bridge2` state serializers
/// (`0x291e600`, `0x44d2370`, `0x5afb950`).
pub const BRIDGE2_SERIALIZED_NAMED_KEYS: [&str; 8] = [
    "eth_id_to_deposit_votes",
    "finished_deposits_data",
    "dvp",
    "dvpd",
    "dvs",
    "bal",
    "last_pruned_deposit_block_number",
    "oaw",
];

/// Complete 15-field `Bridge2` serde schema names observed in `.rodata` `0x7d09dd..0x7d0a99`
/// and `bridge-state-serializer-115` (`0x291e600`, `0x44d2370`, `0x5afb950`).
pub const BRIDGE2_ALL_15_FIELD_NAMES: [&str; BRIDGE2_SERIALIZED_FIELD_COUNT] = [
    "eth_id_to_deposit_votes",
    "finished_deposits_data",
    "dvp",
    "dvpd",
    "dvs",
    "lfd",
    "withdrawal_signatures",
    "withdrawal_finalized_votes",
    "finished_withdrawal_to_time",
    "validator_set_signatures",
    "validator_set_finalized_votes",
    "bal",
    "last_pruned_deposit_block_number",
    "oaw",
    "r",
];

/// Exact panic message emitted at `0x44d8511` (`l1/src/bridge2.rs:147:68`, `.rodata` `0x7d30e2`, len 30)
/// when subtracting a withdrawal amount underflows `Bridge2::bal` (`[rbx + 0x1c8]`).
pub const BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG: &str = "bridge2 withdrawal balance bug";

/// Ok discriminant word (`0x1a2`) checked by `0x44d8448`, `0x44d7b95`, and `0x44d7f64`.
pub const BRIDGE2_OK_DISCRIMINANT: u16 = 0x1a2;

/// Element byte stride (`0x68` = 104 B) of the `finished_deposits_data` ring at `Bridge2 + 0x160..+0x178`
/// (`bridge-state-serializer-115`). The same stride at `0x44d7d4b` indexes withdrawals at +0x98.
pub const BRIDGE2_DEPOSIT_RING_STRIDE: usize = 0x68;

/// Checked withdrawal debit modeling `0x44d8454..0x44d8511` (`sub rax, r14; jb panic`).
pub fn debit_bridge2_balance(balance: &mut u64, amount: u64) -> Result<u64, &'static str> {
    match balance.checked_sub(amount) {
        Some(updated) => {
            *balance = updated;
            Ok(updated)
        }
        None => Err(BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG),
    }
}

use crate::{BridgeRequestKey, WithdrawalMutationRequest};
use std::sync::LazyLock;

/// Operations used by the withdrawal wrapper. The native map representation
/// and the contents of the common error type remain separate questions.
pub trait WithdrawalStore {
    type Error: std::fmt::Debug;

    fn insert_request(
        &mut self,
        key: &BridgeRequestKey,
        request: &WithdrawalMutationRequest,
    ) -> Result<(), Self::Error>;

    fn balance(&mut self) -> &mut u64;
}

/// Wrapper at 0x44d83f0. The insertion at owner + 0x80 precedes the debit.
/// A failed debit leaves the insertion visible at the panic site. The caller
/// owns any subsequent rollback. Only a successful store forces the mode cell.
#[inline]
pub fn record_withdrawal<S: WithdrawalStore>(
    state: &mut S,
    address: [u8; 20],
    recipient: &[u8; 20],
    amount: u64,
    word: u64,
    build_mode: &'static LazyLock<String>,
) {
    let key = BridgeRequestKey { address, word };
    // Preserve the 16 + 4 byte copy at 0x44d8415 before storing the amount.
    let mut request = WithdrawalMutationRequest {
        recipient: [0; 20],
        amount: 0,
    };
    request.recipient[..16].copy_from_slice(&recipient[..16]);
    request.recipient[16..].copy_from_slice(&recipient[16..]);
    request.amount = amount;
    state.insert_request(&key, &request).unwrap();
    let balance = state.balance();
    *balance = balance
        .checked_sub(amount)
        .expect(BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG);
    LazyLock::force(build_mode);
}

/// Early exits from the #115 withdrawal lookup wrapper at 0x44d7b10.
#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawalEntryError {
    /// Tag 0x154 with the rejected word at output +8.
    AmountOutOfRange(u64),
    /// The 112-byte helper result is forwarded verbatim, including its tag.
    /// Use initialized offline images only. Inactive bytes have no defined meaning.
    Forwarded([u8; 112]),
}

/// Gate the amount at input +0x28 before consulting the helper at 0x36ca5b0.
/// The callback supplies a synthetic native result image. Only its first 34
/// bytes are consumed on success. The returned bytes feed the later +0xb8 call.
pub fn withdrawal_entry(
    amount: u64,
    lookup: impl FnOnce() -> [u8; 112],
) -> Result<[u8; 32], WithdrawalEntryError> {
    if amount >= 0x0ccc_cccc_cccc_cccc {
        return Err(WithdrawalEntryError::AmountOutOfRange(amount));
    }
    let image = lookup();
    if image[..2] != BRIDGE2_OK_DISCRIMINANT.to_le_bytes() {
        return Err(WithdrawalEntryError::Forwarded(image));
    }
    Ok(image[2..34].try_into().unwrap())
}

/// Logical arguments ready for the owner+0xb8 helper at 0x44d7df5.
/// The remaining context arguments and helper effects are outside this view.
#[derive(Debug, PartialEq, Eq)]
pub struct WithdrawalHandoff {
    pub key: crate::BridgeRequestKey,
    pub prefix: [u8; 32],
    pub tagged_lookup: [u8; 33],
}

#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawalLookupError {
    Entry(WithdrawalEntryError),
    /// Both outer and nested misses write the same u16 at 0x44d7d90.
    MissingRequest,
}

impl WithdrawalLookupError {
    /// Apply the error stores of 0x44d7b10 to an initialized offline buffer.
    /// The two local errors preserve untouched bytes. A helper error replaces
    /// the whole buffer, including inactive bytes (0x44d7cbd..0x44d7d0e).
    pub fn write_result(&self, output: &mut [u8; 112]) {
        match self {
            Self::Entry(WithdrawalEntryError::Forwarded(image)) => *output = *image,
            _ => {
                output[..2].copy_from_slice(&self.result_word().to_le_bytes());
                if let Self::Entry(WithdrawalEntryError::AmountOutOfRange(amount)) = self {
                    output[8..16].copy_from_slice(&amount.to_le_bytes());
                }
            }
        }
    }

    pub fn result_word(&self) -> u16 {
        match self {
            Self::MissingRequest => 0x94,
            Self::Entry(WithdrawalEntryError::AmountOutOfRange(_)) => 0x154,
            Self::Entry(WithdrawalEntryError::Forwarded(image)) => {
                u16::from_le_bytes([image[0], image[1]])
            }
        }
    }
}

/// Check a native input prefix against the singleton requests created by
/// apply_bridge_request_mutation. This stops before the next helper call.
pub fn lookup_fresh_withdrawal(
    state: &crate::WithdrawalMutationState,
    input: &[u8; 88],
    lookup: impl FnOnce() -> [u8; 112],
) -> Result<WithdrawalHandoff, WithdrawalLookupError> {
    use WithdrawalLookupError::{Entry, MissingRequest};

    let amount = u64::from_le_bytes(input[40..48].try_into().unwrap());
    let payload = withdrawal_entry(amount, lookup).map_err(Entry)?;
    let key = crate::BridgeRequestKey {
        word: u64::from_le_bytes(input[32..40].try_into().unwrap()),
        address: input[48..68].try_into().unwrap(),
    };
    let request = &state
        .requests
        .get(&key)
        .ok_or(MissingRequest)?
        .nested_request;
    if request.recipient != input[68..88] || request.amount != amount {
        return Err(MissingRequest);
    }

    let mut tagged_lookup = [1; 33];
    tagged_lookup[1..].copy_from_slice(&payload);
    Ok(WithdrawalHandoff {
        key,
        prefix: input[..32].try_into().unwrap(),
        tagged_lookup,
    })
}

impl WithdrawalHandoff {
    /// Complete the normal return path given the initialized offline result
    /// image of 0x368c5b0. The callback stands for the ordered owner +0x80,
    /// +0xb8 and +0x1a0 operations on the same logical key. Native key padding
    /// and disposal of helper-owned storage are outside this model.
    pub fn finish(
        self,
        helper: &[u8; 96],
        on_present: impl FnOnce(&crate::BridgeRequestKey),
        output: &mut [u8; 112],
    ) {
        let Ok(()) = self.try_finish(
            helper,
            |key| {
                on_present(key);
                Ok::<_, std::convert::Infallible>(())
            },
            output,
        );
    }

    fn try_finish<E>(
        self,
        helper: &[u8; 96],
        on_present: impl FnOnce(&crate::BridgeRequestKey) -> Result<(), E>,
        output: &mut [u8; 112],
    ) -> Result<(), E> {
        let present = helper[..8] != 0x8000_0000_0000_0001_u64.to_le_bytes();
        if present {
            on_present(&self.key)?;
            output[3..35].copy_from_slice(&helper[64..96]);
        }
        output[2] = u8::from(present);
        output[..2].copy_from_slice(&BRIDGE2_OK_DISCRIMINANT.to_le_bytes());
        Ok(())
    }

    /// Normal continuation at 0x44d7dfa given the underlying 0x368c5b0
    /// image and both collections as they stand after 0x3f0eb10 returns.
    /// Supply the original R9 pointee as finished_value. An offline stop
    /// leaves completed mutations visible and the output untouched.
    pub fn finish_rows(
        self,
        helper: &[u8; 96],
        removals: [WithdrawalRemoval<'_>; 2],
        finished: &mut FinishedWithdrawals,
        finished_value: [u8; 12],
        mut release: impl FnMut(u64, u64),
        output: &mut [u8; 112],
    ) -> Result<(), WithdrawalFinishStop> {
        self.try_finish(
            helper,
            |key| {
                for (side, removal) in [WithdrawalSide::At80, WithdrawalSide::AtB8]
                    .into_iter()
                    .zip(removals)
                {
                    if removal.rows.side != side {
                        return Err(WithdrawalFinishStop::Removal(
                            side,
                            WithdrawalSelectionStop::InvalidStorage,
                        ));
                    }
                    // A miss skips just the payload drop. On a hit the zero
                    // root makes 0x3935fe0 return without a release.
                    let result = match removal.flat {
                        Some(slots) => removal
                            .rows
                            .take_with_tree_cleanup(key, slots, removal.images, &mut release)
                            .map(|_| ()),
                        None => removal
                            .rows
                            .take_tree_with_cleanup(key, removal.images, &mut release)
                            .map(|_| ()),
                    };
                    result.map_err(|stop| WithdrawalFinishStop::Removal(side, stop))?;
                }
                finished
                    .put(key, finished_value, &mut [0; 12])
                    .map_err(WithdrawalFinishStop::Finished)
            },
            output,
        )
    }
}

/// Physical backing for the selected row of a flat outer collection.
/// Supply None for a tree descriptor, Some(&[]) for a zero-capacity ring.
/// The image map covers both enclosing and nested node addresses.
pub struct WithdrawalRemoval<'a> {
    pub rows: &'a mut WithdrawalRows,
    pub flat: Option<&'a [[u8; 96]]>,
    pub images: &'a std::collections::BTreeMap<u64, Vec<u8>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawalFinishStop {
    Removal(WithdrawalSide, WithdrawalSelectionStop),
    Finished(FlatWithdrawalStop),
}

/// Finished index at owner +0x1a0. Only initialized fields of each
/// 48-byte slot are represented. Only pruning interprets the timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedWithdrawals {
    // Retain the complete row as the value so entries() can borrow a pair
    // in either representation. The extra key is not part of the native ABI.
    tree: Option<std::collections::BTreeMap<crate::BridgeRequestKey, FinishedRow>>,
    slots: Vec<Option<FinishedRow>>,
    head: usize,
    len: usize,
}

type FinishedRow = (crate::BridgeRequestKey, [u8; 12]);

/// No model stop remains on a normal insert into valid owned storage.
pub type FlatWithdrawalStop = std::convert::Infallible;

impl FinishedWithdrawals {
    /// Start with an empty flat descriptor of the given capacity.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            tree: None,
            slots: vec![None; capacity],
            head: 0,
            len: 0,
        }
    }

    pub fn is_tree(&self) -> bool {
        self.tree.is_some()
    }

    /// Flat capacity and head are both zero after promotion.
    pub fn capacity(&self) -> usize {
        self.slots.len()
    }

    // 0x455eba0, reached only for a full ring below the conversion limit.
    // For a full ring the low segment has exactly head elements and the
    // capacity increase can always accommodate either segment.
    fn grow_full(&mut self) {
        let old = self.len;
        let new = (2 * old).max(4);
        self.slots.resize(new, None);
        let high = old - self.head;
        if self.head == 0 {
            return;
        }
        if high <= self.head {
            self.slots[self.head..].rotate_right(new - old);
            self.head = new - high;
        } else {
            for i in 0..self.head {
                self.slots.swap(i, old + i);
            }
        }
    }

    pub fn head(&self) -> usize {
        self.head
    }

    pub fn entries(&self) -> impl Iterator<Item = &(crate::BridgeRequestKey, [u8; 12])> {
        (0..self.len)
            .map(|i| self.slots[self.physical(i)].as_ref().unwrap())
            .chain(self.tree.iter().flat_map(|tree| tree.values()))
    }

    fn physical(&self, index: usize) -> usize {
        (self.head + index) % self.slots.len()
    }

    /// Remove finished withdrawals at or before the cutoff (0x44d7af4).
    /// As in the native tree iterator, initialized timestamps have a
    /// nonzero first word. The remaining two words compare unsigned.
    pub fn prune(&mut self, cutoff: crate::BridgeTime) {
        let newer = |(_, value): &FinishedRow| {
            let (words, _) = value.as_chunks::<4>();
            crate::BridgeTime::new(
                i32::from_le_bytes(words[0]),
                u32::from_le_bytes(words[1]),
                u32::from_le_bytes(words[2]),
            ) > cutoff
        };

        if let Some(tree) = &mut self.tree {
            tree.retain(|_, row| newer(row));
            // 0x3cea6bc and 0x3cea7db. Collect in key order, with exactly
            // one slot per survivor and head zero, even for an empty tree.
            if tree.len() < crate::small_map::TREE_MIN_ROWS {
                let rows = self.tree.take().unwrap().into_values();
                self.slots = rows.map(Some).collect();
                self.len = self.slots.len();
                self.head = 0;
            }
            return;
        }

        // 0x454fe50 compacts toward the existing head. Inactive native
        // slots have no represented value, including after a full drain.
        let mut kept = 0;
        for i in 0..self.len {
            let src = self.physical(i);
            let row = self.slots[src].take().unwrap();
            if newer(&row) {
                let dst = self.physical(kept);
                self.slots[dst] = Some(row);
                kept += 1;
            }
        }
        self.len = kept;
    }

    /// 0x3ce0ac0. A hit exchanges all twelve bytes. Insertion
    /// writes just the low four zero bytes of the native previous-value
    /// result. Only a miss can promote a flat ring.
    pub fn put(
        &mut self,
        key: &crate::BridgeRequestKey,
        value: [u8; 12],
        previous: &mut [u8; 12],
    ) -> Result<(), FlatWithdrawalStop> {
        let mut lo = 0;
        let mut hi = self.len;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let slot = self.physical(mid);
            let (stored, old) = self.slots[slot].as_mut().unwrap();
            match (*stored).cmp(key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    *previous = std::mem::replace(old, value);
                    return Ok(());
                }
            }
        }
        // 0x3ce0c7a takes the ring before collecting it. Rotate away
        // the wrap before consuming exactly the initialized prefix.
        if self.len >= 64 {
            let mut rows = std::mem::take(&mut self.slots);
            rows.rotate_left(std::mem::take(&mut self.head));
            let live = rows.into_iter().take(std::mem::take(&mut self.len));
            self.tree = Some(
                live.map(|slot| {
                    let row = slot.unwrap();
                    (row.0.clone(), row)
                })
                .collect(),
            );
        }
        if let Some(tree) = &mut self.tree {
            match tree.insert(key.clone(), (key.clone(), value)) {
                Some((_, old)) => *previous = old,
                None => previous[..4].fill(0),
            }
            return Ok(());
        }
        if self.len == self.slots.len() {
            self.grow_full();
        }

        // 0x454996d moves the prefix on ties, including the empty case.
        if self.len - lo >= lo {
            self.head = self.physical(self.slots.len() - 1);
            for i in 0..lo {
                let dst = self.physical(i);
                let src = self.physical(i + 1);
                self.slots.swap(dst, src);
            }
        } else {
            for i in (lo..self.len).rev() {
                let dst = self.physical(i + 1);
                let src = self.physical(i);
                self.slots.swap(dst, src);
            }
        }
        let slot = self.physical(lo);
        self.slots[slot] = Some((key.clone(), value));
        self.len += 1;
        previous[..4].fill(0);
        Ok(())
    }
}

/// Owner-relative collection bases at 0x44d7e05 and 0x44d7daa.
/// Each flat descriptor begins another 24 bytes into the collection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WithdrawalSide {
    At80,
    AtB8,
}

/// Initialized projection of the 104-byte slots. The value image is opaque,
/// including embedded native addresses. No host pointer is constructed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WithdrawalRows {
    side: WithdrawalSide,
    slots: Vec<Option<(crate::BridgeRequestKey, [u8; 72])>>,
    head: usize,
    len: usize,
}

impl WithdrawalRows {
    /// Import logical rows into a reserved ring. Invalid fixture geometry and
    /// duplicate or unordered keys are rejected locally.
    pub fn from_sorted(
        side: WithdrawalSide,
        capacity: usize,
        head: usize,
        rows: Vec<(crate::BridgeRequestKey, [u8; 72])>,
    ) -> Option<Self> {
        let len = rows.len();
        if head >= capacity.max(1) || len > capacity || rows.windows(2).any(|w| w[0].0 >= w[1].0) {
            return None;
        }
        let mut slots = vec![None; capacity];
        for (i, row) in rows.into_iter().enumerate() {
            slots[(head + i) % capacity] = Some(row);
        }
        Some(Self {
            side,
            slots,
            head,
            len,
        })
    }

    pub fn head(&self) -> usize {
        self.head
    }

    fn physical(&self, i: usize) -> usize {
        (self.head + i) % self.slots.len()
    }

    pub fn entries(&self) -> impl Iterator<Item = &(crate::BridgeRequestKey, [u8; 72])> {
        (0..self.len).map(|i| self.slots[self.physical(i)].as_ref().unwrap())
    }

    /// Flat removal plus the immediate caller's absence test. The caller
    /// checks the tag only after the hit has changed the ring.
    pub fn take(&mut self, key: &crate::BridgeRequestKey) -> Option<[u8; 72]> {
        let mut lo = 0;
        let mut hi = self.len;
        while lo < hi {
            let mid = (lo + hi) / 2;
            let slot = self.physical(mid);
            match self.slots[slot].as_ref().unwrap().0.cmp(key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => {
                    let (_, value) = self.slots[slot].take().unwrap();
                    self.len -= 1;
                    if self.len - mid >= mid {
                        for i in (0..mid).rev() {
                            let pair = (self.physical(i), self.physical(i + 1));
                            self.slots.swap(pair.0, pair.1);
                        }
                        self.head = self.physical(1);
                    } else {
                        for i in mid..self.len {
                            let pair = (self.physical(i), self.physical(i + 1));
                            self.slots.swap(pair.0, pair.1);
                        }
                    }
                    let absent = match self.side {
                        WithdrawalSide::At80 => value[..4] == 2_u32.to_le_bytes(),
                        WithdrawalSide::AtB8 => {
                            value[..8] == 0x8000_0000_0000_0001_u64.to_le_bytes()
                        }
                    };
                    return (!absent).then_some(value);
                }
            }
        }
        None
    }
}

/// Stops after outer removal. InvalidStorage is a fixture error. Nonempty
/// records the static UD2 branch for a valid flat descriptor and non-null
/// base, without executing a trap or asserting reachability from a request.
#[derive(Debug, PartialEq, Eq)]
pub enum WithdrawalSelectionStop {
    InvalidStorage,
    Tree,
    Nonempty,
    /// A populated second tree reaches the uninhabited NoVoter
    /// diagnostic on the first handle, before any release.
    NoVoter,
}

/// Offline projection of the discarded-handle iterator. Validate both
/// directions of each edge before relying on postorder release.
struct WithdrawalDrain<'a> {
    images: &'a std::collections::BTreeMap<u64, Vec<u8>>,
    enclosing: Option<WithdrawalSide>,
    leaf: usize,
    parent_offset: usize,
    remaining: u64,
    release: &'a mut dyn FnMut(u64, u64),
}

impl WithdrawalDrain<'_> {
    fn visit(
        &mut self,
        ptr: u64,
        height: u64,
        parent: u64,
        edge: usize,
    ) -> Result<(), WithdrawalSelectionStop> {
        use WithdrawalSelectionStop::InvalidStorage;
        // A valid nonempty internal node branches at least twice.
        // Bound recursion even on a corrupt offline image.
        if ptr == 0 || height >= 64 {
            return Err(InvalidStorage);
        }
        let node = self.images.get(&ptr).ok_or(InvalidStorage)?;
        let size = self.leaf + if height == 0 { 0 } else { 96 };
        if node.len() != size {
            return Err(InvalidStorage);
        }
        let word = |i: usize| u64::from_le_bytes(node[i..i + 8].try_into().unwrap());
        let short = |i: usize| u16::from_le_bytes(node[i..i + 2].try_into().unwrap()) as usize;
        let count = short(self.leaf - 6);
        if word(self.parent_offset) != parent
            || (parent != 0 && short(self.leaf - 8) != edge)
            || count > 11
            || (height != 0 && count == 0)
        {
            return Err(InvalidStorage);
        }
        self.remaining = self
            .remaining
            .checked_sub(count as u64)
            .ok_or(InvalidStorage)?;
        // A completed child is released before the separator to its right.
        // The final edge has no corresponding separator.
        for index in 0..=count {
            if height != 0 {
                self.visit(word(self.leaf + index * 8), height - 1, ptr, index)?;
            }
            if let Some(side) = self.enclosing {
                if index < count {
                    side.release_pair(&node[index * 64..][..64], Some(self.images), self.release)?;
                }
            }
        }
        if parent == 0 && self.remaining != 0 {
            return Err(InvalidStorage);
        }
        (self.release)(ptr, size as u64);
        Ok(())
    }
}

impl WithdrawalRows {
    /// Select the first result word from the nested flat lookup. The caller
    /// supplies the removed row's backing storage in physical order. Occupied
    /// keys must be sorted and unique in logical order. Pointer words in the
    /// image are never dereferenced. Cleanup and the repeated lookup are omitted.
    pub fn take_selected(
        &mut self,
        key: &crate::BridgeRequestKey,
        storage: &[[u8; 96]],
    ) -> Result<bool, WithdrawalSelectionStop> {
        self.select_flat(key, storage, None, None)
    }

    /// As take_selected, including flat and single-leaf cleanup. Supply backing
    /// even for an odd tag. Each callback receives the opaque address word
    /// and byte count sent to GOT 0x64df4a0. No pointer is dereferenced.
    /// Assume valid trees (leaf count equals descriptor length, no parent).
    /// A taller tree stops cleanup after previously emitted calls.
    pub fn take_with_cleanup(
        &mut self,
        key: &crate::BridgeRequestKey,
        storage: &[[u8; 96]],
        mut release: impl FnMut(u64, u64),
    ) -> Result<bool, WithdrawalSelectionStop> {
        self.select_flat(key, storage, Some(&mut release), None)
    }

    /// As take_with_cleanup, with complete node images for every non-null
    /// cleanup tree. Keys are opaque pointer words. Assume disjoint valid
    /// trees. Fixture errors may leave a prefix of releases visible.
    /// The enclosing 96-byte slot collection must still be flat.
    pub fn take_with_tree_cleanup(
        &mut self,
        key: &crate::BridgeRequestKey,
        storage: &[[u8; 96]],
        images: &std::collections::BTreeMap<u64, Vec<u8>>,
        mut release: impl FnMut(u64, u64),
    ) -> Result<bool, WithdrawalSelectionStop> {
        self.select_flat(key, storage, Some(&mut release), Some(images))
    }

    fn select_flat(
        &mut self,
        key: &crate::BridgeRequestKey,
        storage: &[[u8; 96]],
        release: Option<&mut dyn FnMut(u64, u64)>,
        images: Option<&std::collections::BTreeMap<u64, Vec<u8>>>,
    ) -> Result<bool, WithdrawalSelectionStop> {
        use WithdrawalSelectionStop::*;
        let Some(value) = self.take(key) else {
            return Ok(false);
        };
        let (tag, descriptor) = match self.side {
            WithdrawalSide::At80 => (0, 40),
            WithdrawalSide::AtB8 => (32, 0),
        };
        let skip = value[tag] & 1 != 0;
        if skip && release.is_none() {
            return Ok(false);
        }
        let word = |bytes: &[u8], start: usize| {
            u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
        };
        const TREE: u64 = 1 << 63;
        let capacity = word(&value, descriptor);
        if capacity == TREE {
            return Err(Tree);
        }
        let head = word(&value, descriptor + 16) as usize;
        let len = word(&value, descriptor + 24) as usize;
        if capacity != storage.len() as u64 || head >= storage.len().max(1) || len > storage.len() {
            return Err(InvalidStorage);
        }
        let lookup = || {
            if skip {
                return Ok(false);
            }
            let mut lo = 0;
            let mut hi = len;
            while lo < hi {
                let mid = (lo + hi) / 2;
                let slot = &storage[(head + mid) % storage.len()];
                match self.side.compare(&value, &slot[..32]) {
                    std::cmp::Ordering::Less => lo = mid + 1,
                    std::cmp::Ordering::Greater => hi = mid,
                    std::cmp::Ordering::Equal => return Self::selected_value(&slot[32..]),
                }
            }
            Ok(false)
        };
        let selected = lookup()?;
        if let Some(release) = release {
            // The second successful search drops a zero-root temporary.
            // No storage changed between the two searches.
            lookup()?;
            for i in 0..len {
                let row = &storage[(head + i) % storage.len()];
                self.side.release_pair(&row[32..], images, release)?;
            }
            if capacity != 0 {
                release(word(&value, descriptor + 8), capacity.wrapping_mul(96));
            }
        }
        Ok(selected)
    }
}

impl WithdrawalRows {
    /// Defined qwords of the normal 32-byte return at 0x3689fd0 / 0x36898b0.
    /// None means unspecified, even when the wrapper copies stack bytes.
    /// The caller drops the payload only for tag one. Its zero root makes
    /// 0x3935fe0 return before inspecting the unspecified middle word.
    pub fn take_result(
        &mut self,
        key: &crate::BridgeRequestKey,
        storage: &[[u8; 96]],
    ) -> Result<[Option<u64>; 4], WithdrawalSelectionStop> {
        self.take_selected(key, storage).map(Self::result_words)
    }

    fn result_words(selected: bool) -> [Option<u64>; 4] {
        if selected {
            [Some(1), Some(0), None, Some(0)]
        } else {
            [Some(0), None, None, None]
        }
    }

    /// Like take_result for a tree-backed collection inside the removed row.
    /// Only the search path needs images. Assume ordered, unique keys and
    /// valid child links. Opaque words identify nodes, never host addresses.
    /// This projects the result without the repeated lookup or releases.
    pub fn take_tree_result(
        &mut self,
        key: &crate::BridgeRequestKey,
        images: &std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<[Option<u64>; 4], WithdrawalSelectionStop> {
        let Some(value) = self.take(key) else {
            return Ok(Self::result_words(false));
        };
        self.search_tree(&value, images)
    }

    /// Include the repeated selection and normal destruction of the removed
    /// tree. Images must describe disjoint trees with valid lengths and links.
    /// Invalid fixtures can leave a prefix of the release trace visible.
    pub fn take_tree_with_cleanup(
        &mut self,
        key: &crate::BridgeRequestKey,
        images: &std::collections::BTreeMap<u64, Vec<u8>>,
        mut release: impl FnMut(u64, u64),
    ) -> Result<[Option<u64>; 4], WithdrawalSelectionStop> {
        let Some(value) = self.take(key) else {
            return Ok(Self::result_words(false));
        };
        let result = self.search_tree(&value, images)?;
        // The repeated hit consumes a zero-root temporary before cleanup.
        self.search_tree(&value, images)?;
        let desc = match self.side {
            WithdrawalSide::At80 => 40,
            WithdrawalSide::AtB8 => 0,
        };
        let word = |i: usize| u64::from_le_bytes(value[desc + i..desc + i + 8].try_into().unwrap());
        if word(0) != 1 << 63 {
            return Err(WithdrawalSelectionStop::InvalidStorage);
        }
        if word(8) != 0 {
            WithdrawalDrain {
                images,
                enclosing: Some(self.side),
                leaf: 0x430,
                parent_offset: 0x420,
                remaining: word(24),
                release: &mut release,
            }
            .visit(word(8), word(16), 0, 0)?;
        }
        Ok(result)
    }

    fn search_tree(
        &self,
        value: &[u8; 72],
        images: &std::collections::BTreeMap<u64, Vec<u8>>,
    ) -> Result<[Option<u64>; 4], WithdrawalSelectionStop> {
        use WithdrawalSelectionStop::InvalidStorage;
        let (tag, desc) = match self.side {
            WithdrawalSide::At80 => (0, 40),
            WithdrawalSide::AtB8 => (32, 0),
        };
        if value[tag] & 1 != 0 {
            return Ok(Self::result_words(false));
        }
        let word = |i| u64::from_le_bytes(value[i..i + 8].try_into().unwrap());
        if word(desc) != 1 << 63 {
            return Err(InvalidStorage);
        }
        let mut ptr = word(desc + 8);
        if ptr == 0 {
            return Ok(Self::result_words(false));
        }
        let mut height = word(desc + 16);
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let node = images.get(&ptr).ok_or(InvalidStorage)?;
            if !seen.insert(ptr) || node.len() < 0x430 {
                return Err(InvalidStorage);
            }
            let count = u16::from_le_bytes([node[0x42a], node[0x42b]]) as usize;
            if count > 11 {
                return Err(InvalidStorage);
            }
            // 0x35be980 and the inline scan at 0x368997f store the
            // values before the keys. Equality ends descent at any height.
            let mut index = 0;
            while index < count {
                let offset = 0x2c0 + index * 32;
                match self.side.compare(value, &node[offset..offset + 32]) {
                    std::cmp::Ordering::Less => index += 1,
                    std::cmp::Ordering::Greater => break,
                    std::cmp::Ordering::Equal => {
                        let start = index * 64;
                        return Self::selected_value(&node[start..start + 64])
                            .map(Self::result_words);
                    }
                }
            }
            if height == 0 {
                return Ok(Self::result_words(false));
            }
            height -= 1;
            let edge = 0x430 + index * 8;
            ptr = u64::from_le_bytes(
                node.get(edge..edge + 8)
                    .ok_or(InvalidStorage)?
                    .try_into()
                    .unwrap(),
            );
            if ptr == 0 {
                return Err(InvalidStorage);
            }
        }
    }

    fn selected_value(value: &[u8]) -> Result<bool, WithdrawalSelectionStop> {
        use WithdrawalSelectionStop::{NoVoter, Nonempty};
        let word = |i| u64::from_le_bytes(value[i..i + 8].try_into().unwrap());
        // Both iterator constructors suppress stale length for a null root.
        if word(56) == 0 {
            Ok(true)
        } else if word(32) != 1 << 63 {
            Err(Nonempty)
        } else if word(40) == 0 {
            Ok(true)
        } else {
            Err(NoVoter)
        }
    }
}

impl WithdrawalSide {
    fn release_pair(
        self,
        row: &[u8],
        images: Option<&std::collections::BTreeMap<u64, Vec<u8>>>,
        release: &mut dyn FnMut(u64, u64),
    ) -> Result<(), WithdrawalSelectionStop> {
        use WithdrawalSelectionStop::*;
        const TREE: u64 = 1 << 63;
        let word = |bytes: &[u8], start: usize| {
            u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
        };
        let (first_stride, first_leaf, second_stride, second_leaf) = match self {
            WithdrawalSide::At80 => (104, 0x488, 72, 0x328),
            WithdrawalSide::AtB8 => (32, 0x170, 0, 0x10),
        };
        for (start, stride, leaf) in [
            (0, first_stride, first_leaf),
            (32, second_stride, second_leaf),
        ] {
            let count = word(row, start);
            let ptr = word(row, start + 8);
            if count == TREE {
                if ptr == 0 {
                    continue;
                }
                if let Some(images) = images {
                    WithdrawalDrain {
                        images,
                        enclosing: None,
                        leaf: leaf as usize,
                        parent_offset: if start == 0 { 0x160 } else { 0 },
                        remaining: word(row, start + 24),
                        release,
                    }
                    .visit(ptr, word(row, start + 16), 0, 0)?;
                    continue;
                }
                if word(row, start + 16) != 0 {
                    return Err(Tree);
                }
                if word(row, start + 24) > 11 {
                    return Err(InvalidStorage);
                }
                // Each key yields a discarded handle. Only the terminal
                // step releases the parentless leaf, even at length zero.
                release(ptr, leaf);
            } else if count != 0 && stride != 0 {
                release(ptr, count.wrapping_mul(stride));
            }
        }
        Ok(())
    }

    fn compare(self, value: &[u8; 72], stored: &[u8]) -> std::cmp::Ordering {
        match self {
            Self::At80 => stored[8..28].cmp(&value[16..36]).then_with(|| {
                let a = u64::from_le_bytes(stored[..8].try_into().unwrap());
                let b = u64::from_le_bytes(value[8..16].try_into().unwrap());
                a.cmp(&b)
            }),
            Self::AtB8 => stored.cmp(&value[33..65]),
        }
    }
}
