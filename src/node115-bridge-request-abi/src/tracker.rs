//! Logical tag-one tracker through the owned return at 0x368b948.
//! Only states with empty secondary stores are represented.
extern crate alloc;
use self::alloc::collections::BTreeMap;
use crate::{
    withdrawal_position, SelectionUpdate, WithdrawalHistory, WithdrawalInputs, WithdrawalKey,
    WithdrawalStore,
};

#[derive(Default, Debug, PartialEq, Eq)]
pub struct WithdrawalGroup {
    pub selection: Option<WithdrawalKey>,
    pub pairs: BTreeMap<WithdrawalKey, WithdrawalStore>,
}

#[derive(Default, Debug, PartialEq, Eq)]
pub struct WithdrawalTracker(pub BTreeMap<WithdrawalKey, WithdrawalGroup>);

#[derive(Debug, PartialEq, Eq)]
pub enum TrackResult {
    LimitReached,
    Pair(SelectionUpdate),
}

/// Initialized fields of a selected tag-one return. The secondary store
/// is empty in this projection. No native pointers or padding are exposed.
#[derive(Debug, PartialEq, Eq)]
pub struct WithdrawalSelection {
    pub primary: WithdrawalStore,
    pub nested: WithdrawalKey,
}

impl WithdrawalTracker {
    /// Count one vote per unselected pair containing this signer, including
    /// other pairs under an outer key that already has a selection.
    pub fn pending_votes(&self, signer: &[u8; 32]) -> usize {
        self.0.values().fold(0usize, |total, group| {
            let mut votes = 0;
            for (key, store) in &group.pairs {
                if Some(*key) == group.selection {
                    continue;
                }
                let present = match store {
                    WithdrawalStore::Ring(rows) => withdrawal_position(rows, signer).is_ok(),
                    WithdrawalStore::Tree(tree) => tree.contains_key(signer),
                };
                votes += usize::from(present);
            }
            total.saturating_add(votes)
        })
    }

    /// Direct tracker entry. The 0x44d7210 wrapper separately requires a
    /// pair hit before calling this function. None rejects unsupported tags.
    pub fn track(
        &mut self,
        request: &WithdrawalInputs,
        history: &WithdrawalHistory,
        epoch: u64,
    ) -> Option<TrackResult> {
        self.track_with_selection(request, history, epoch)
            .map(|(result, _)| result)
    }

    /// Retain the owned result of 0x368acd0. Only a new quorum crossing
    /// copies the updated pair. Later writes cannot mutate this snapshot.
    pub fn track_with_selection(
        &mut self,
        request: &WithdrawalInputs,
        history: &WithdrawalHistory,
        epoch: u64,
    ) -> Option<(TrackResult, Option<WithdrawalSelection>)> {
        if request.tagged[0] != 1 {
            return None;
        }
        let signer: &[u8; 32] = request.tagged[1..].try_into().unwrap();
        if !history
            .get(&epoch)
            .is_some_and(|entry| entry.contains_key(signer))
        {
            return Some((TrackResult::Pair(SelectionUpdate::SignerMissing), None));
        }
        let keys = request.keys;
        let outer = self.0.get(&keys.outer);
        if outer
            .and_then(|group| group.selection)
            .is_some_and(|selected| selected != keys.nested)
        {
            return Some((TrackResult::Pair(SelectionUpdate::Conflict), None));
        }
        if !outer.is_some_and(|group| group.pairs.contains_key(&keys.nested))
            && self.pending_votes(signer) >= 2200
        {
            return Some((TrackResult::LimitReached, None));
        }
        let group = self.0.entry(keys.outer).or_default();
        let store = group
            .pairs
            .entry(keys.nested)
            .or_insert_with(|| WithdrawalStore::Ring(Default::default()));
        let update = request.apply_withdrawal_history(
            &mut group.selection,
            store,
            history,
            epoch,
            &mut [0; 112],
        )?;
        let snapshot = (update == SelectionUpdate::Selected).then(|| WithdrawalSelection {
            nested: request.keys.nested,
            primary: match store {
                WithdrawalStore::Ring(rows) => WithdrawalStore::Ring(copy_primary(rows)),
                WithdrawalStore::Tree(rows) => WithdrawalStore::Tree(rows.clone()),
            },
        });
        Some((TrackResult::Pair(update), snapshot))
    }
}

use self::alloc::collections::VecDeque;
use crate::WithdrawalRow;

#[inline(never)]
fn copy_primary(rows: &VecDeque<WithdrawalRow>) -> VecDeque<WithdrawalRow> {
    rows.clone()
}

impl WithdrawalTracker {
    /// Normal tag-five wrapper at 0x44d7210 on a stable snapshot.
    /// The first callback models the intervening helpers from encoded ABI
    /// to initialized reply, including the earlier error mapped to tag 1.
    /// The second supplies the later helper reply. No signing is performed.
    /// None denotes a wrapper exit before tracking. Only output is native.
    pub fn process_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        first: impl FnOnce(&[u8; crate::ENCODED_LEN]) -> [u8; 21],
        second: impl FnOnce() -> [u8; 112],
        active: (&WithdrawalHistory, u64),
        output: &mut [u8; 112],
    ) -> Option<TrackResult> {
        let request = crate::handoff::prepare_with_reply(
            input,
            expected,
            |keys| {
                first(&crate::encode_request_withdrawal(
                    &keys.outer.address,
                    &keys.nested.address,
                    keys.nested.word,
                    keys.outer.word,
                ))
            },
            second,
            |keys| {
                self.0
                    .get(&keys.outer)
                    .is_some_and(|group| group.pairs.contains_key(&keys.nested))
            },
            output,
        )?;
        let (result, selection) = self.track_with_selection(&request, active.0, active.1)?;
        output[..2].copy_from_slice(&0x1a2u16.to_le_bytes());
        drop(selection);
        Some(result)
    }
}

impl WithdrawalTracker {
    /// Project the conversion return at 0x44d7353 onto the existing reply
    /// and tracker paths. Supply initialized snapshots, never native pointers.
    /// The encoder feeds a logical producer boundary spanning both calls.
    /// The error adapter receives the opaque three-word image by value.
    #[allow(clippy::too_many_arguments)]
    pub fn process_converted_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        convert: impl FnOnce(&[u8; crate::ENCODED_LEN]) -> [u8; 33],
        adapt_error: impl FnOnce([u8; 24]) -> u64,
        recover: impl FnOnce(&[u8; 72], &[u8; 32]) -> [u8; 21],
        second: impl FnOnce() -> [u8; 112],
        active: (&WithdrawalHistory, u64),
        output: &mut [u8; 112],
    ) -> Option<TrackResult> {
        self.process_withdrawal(
            input,
            expected,
            |encoded| {
                let converted = convert(encoded);
                if converted[0] == 1 {
                    let error = adapt_error(converted[8..32].try_into().unwrap());
                    // Only these fields are read at the common failure exit.
                    let mut reply = [0; 21];
                    reply[0] = 1;
                    reply[8..16].copy_from_slice(&error.to_le_bytes());
                    reply
                } else {
                    recover(
                        input[16..88].try_into().unwrap(),
                        converted[1..33].try_into().unwrap(),
                    )
                }
            },
            second,
            active,
            output,
        )
    }
}

impl WithdrawalTracker {
    /// From the struct helper reply at 0x46e1df0 to the conversion return.
    /// The caller supplies the domain result and opaque digest, formatting
    /// and allocation boundaries. Output padding is synthetic zero fill.
    /// None rejects a selector outside the six established table entries.
    pub fn withdrawal_conversion(
        domain: &[u8; 32],
        structure: &[u8; 33],
        digest: impl FnOnce(&[u8; 66]) -> [u8; 32],
        format_error: impl FnOnce(&[u8; 24]) -> [u8; 24],
        own_message: impl FnOnce(&'static str) -> [u8; 24],
    ) -> Option<[u8; 33]> {
        let mut result = [0; 33];
        if structure[0] != 1 {
            let mut envelope = [0; 66];
            envelope[..2].copy_from_slice(&[0x19, 1]);
            envelope[2..34].copy_from_slice(domain);
            envelope[34..].copy_from_slice(&structure[1..]);
            result[1..].copy_from_slice(&digest(&envelope));
        } else {
            let image: &[u8; 24] = structure[8..32].try_into().unwrap();
            let head = u64::from_le_bytes(image[..8].try_into().unwrap());
            let selector = head.checked_sub(1 << 63).unwrap_or(5);
            let message = match selector {
                0 => own_message("Failed to serialize serde JSON object"),
                1 => own_message("Failed to decode hex value"),
                2 => own_message("Failed to make struct hash from values"),
                3 => own_message("Failed to convert slice into byte array"),
                4 => own_message("Nested Eip712 struct not implemented. Failed to parse."),
                5 => format_error(image),
                _ => return None,
            };
            result[0] = 1;
            result[8..32].copy_from_slice(&message);
        }
        Some(result)
    }
}

impl WithdrawalTracker {
    /// Agent return at 0x14ceb60 from the type helper's initialized reply.
    /// The source is the pointed-to slice, not its native descriptor.
    /// Error padding is synthetic. Neither digest runs on a type error.
    pub fn withdrawal_structure(
        type_reply: &[u8; 33],
        source: &[u8],
        connection: &[u8; 32],
        mut digest: impl FnMut(&[u8]) -> [u8; 32],
    ) -> [u8; 33] {
        let mut reply = [0; 33];
        if type_reply[0] == 1 {
            reply[0] = 1;
            reply[8..32].copy_from_slice(&type_reply[8..32]);
            return reply;
        }
        // Each tag-four token's limb reversal cancels in the ABI encoder.
        let mut words = [0; 96];
        words[..32].copy_from_slice(&type_reply[1..]);
        words[32..64].copy_from_slice(&digest(source));
        words[64..].copy_from_slice(connection);
        reply[1..].copy_from_slice(&digest(&words));
        reply
    }
}

impl WithdrawalTracker {
    /// Successful tag-five conversion, after resolving the contract for
    /// the selected mode. Supply Keccak-256. No signature or key is needed.
    /// The result feeds process_converted_withdrawal's convert callback.
    pub fn withdrawal_digest_reply(
        encoded: &[u8; crate::ENCODED_LEN],
        contract: &[u8; 20],
        mode: u8,
        mut keccak: impl FnMut(&[u8]) -> [u8; 32],
    ) -> [u8; 33] {
        Self::withdrawal_digest_from_request(keccak(encoded), contract, mode, keccak)
    }

    fn withdrawal_digest_from_request(
        request: [u8; 32],
        contract: &[u8; 20],
        mode: u8,
        mut keccak: impl FnMut(&[u8]) -> [u8; 32],
    ) -> [u8; 33] {
        // 0x4526f31 flattens the resolved address and request digest.
        let mut pair = [0; 64];
        pair[12..32].copy_from_slice(contract);
        pair[32..].copy_from_slice(&request);
        let connection = keccak(&pair);

        // 0x452704b selects the chain, but the source stays 'a'.
        let chain: u64 = if mode == 3 { 42161 } else { 421614 };
        let mut fields = [0; 160];
        // Preserve the hash call order at 0x169e950, independent of word order.
        fields[32..64].copy_from_slice(&keccak(b"Exchange"));
        fields[64..96].copy_from_slice(&keccak(b"1"));
        fields[..32].copy_from_slice(&keccak(
            b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
        ));
        fields[120..128].copy_from_slice(&chain.to_be_bytes());
        // Present zero verifying contract, absent salt.
        let domain = keccak(&fields);
        let mut agent = [0; 33];
        agent[1..].copy_from_slice(&keccak(b"Agent(string source,bytes32 connectionId)"));
        let structure = Self::withdrawal_structure(&agent, b"a", &connection, &mut keccak);
        Self::withdrawal_conversion(
            &domain,
            &structure,
            |bytes| keccak(bytes),
            |_| unreachable!("fixed Agent type succeeded"),
            |_| unreachable!("fixed Agent type succeeded"),
        )
        .expect("success has no error selector")
    }
}

impl WithdrawalTracker {
    /// Project 0x4526e60 through the return of 0x154ad50 on a stable
    /// registry snapshot. A miss is None. The caller unwraps it separately.
    /// Modes outside the four Chain formatter arms are invalid inputs.
    pub fn withdrawal_contract(
        mode: u8,
        registry: &BTreeMap<u8, BTreeMap<u128, [u8; 20]>>,
    ) -> Option<[u8; 20]> {
        let (network, name) = Self::contract_key(mode);
        registry.get(&network)?.get(&name).copied()
    }

    pub(crate) fn contract_key(mode: u8) -> (u8, u128) {
        let suffix: &[u8] = match mode {
            0 => b"Local",
            1 => b"Sandbox",
            2 => b"Testnet",
            3 => b"Mainnet",
            _ => panic!("unknown Chain formatter arm"),
        };
        let mut name = [0; 16];
        name[..7].copy_from_slice(b"Bridge2");
        name[7..7 + suffix.len()].copy_from_slice(suffix);
        let network = if mode == 3 { 2 } else { 3 };
        (network, u128::from_le_bytes(name))
    }
}

impl WithdrawalTracker {
    /// Tag-five caller with a stable contract registry and the fixed
    /// Exchange/Agent schema. Supply Keccak-256 and initialized replies
    /// from recovery and signer lookup. No signature operation runs here.
    ///
    /// # Panics
    /// After the amount guard and request hash, a missing contract reaches
    /// the Option unwrap at 0x45270af. Only modes 0..=3 are supported.
    #[allow(clippy::too_many_arguments)]
    pub fn process_registered_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        mode: u8,
        registry: &BTreeMap<u8, BTreeMap<u128, [u8; 20]>>,
        mut keccak: impl FnMut(&[u8]) -> [u8; 32],
        recover: impl FnOnce(&[u8; 72], &[u8; 32]) -> [u8; 21],
        second: impl FnOnce() -> [u8; 112],
        active: (&WithdrawalHistory, u64),
        output: &mut [u8; 112],
    ) -> Option<TrackResult> {
        self.process_converted_withdrawal(
            input,
            expected,
            |encoded| {
                let request = keccak(encoded);
                let contract = Self::withdrawal_contract(mode, registry).unwrap();
                Self::withdrawal_digest_from_request(request, &contract, mode, keccak)
            },
            |_| unreachable!("fixed schema conversion succeeded"),
            recover,
            second,
            active,
            output,
        )
    }
}

impl WithdrawalTracker {
    /// Stable tag-five path from the amount guard through a paired update.
    /// The roster supplies both the address lookup and the stake projection.
    /// Scratch is a synthetic initialized image before request staging. Its
    /// gaps have no defined native value. Recovery remains an external reply.
    ///
    /// # Panics
    /// As in process_registered_withdrawal, modes must be 0..=3 and the
    /// selected contract must exist after the guard.
    #[allow(clippy::too_many_arguments)]
    pub fn process_roster_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        mode: u8,
        registry: &BTreeMap<u8, BTreeMap<u128, [u8; 20]>>,
        mut keccak: impl FnMut(&[u8]) -> [u8; 32],
        recover: impl FnOnce(&[u8; 72], &[u8; 32]) -> [u8; 21],
        active: (&crate::WithdrawalRoster, u64),
        mut scratch: [u8; 112],
        output: &mut [u8; 112],
    ) -> Option<SelectionUpdate> {
        let encoded = match crate::encode_withdrawal_from_caller(input) {
            Ok(bytes) => bytes,
            Err(error) => {
                output[..2].copy_from_slice(&error.tag.to_le_bytes());
                output[8..16].copy_from_slice(&error.scalar0.to_le_bytes());
                return None;
            }
        };
        let request = keccak(&encoded);
        let contract = Self::withdrawal_contract(mode, registry).unwrap();
        let converted = Self::withdrawal_digest_from_request(request, &contract, mode, keccak);
        let first = recover(
            input[16..88].try_into().unwrap(),
            converted[1..].try_into().unwrap(),
        );
        let (roster, epoch) = active;
        let prepared = crate::prepare_withdrawal(
            input,
            expected,
            &first,
            || {
                // RSP is reused for tag five, conversion, then signer lookup.
                // Only these request fields survive the 33-byte conversion.
                scratch[..33].copy_from_slice(&converted);
                scratch[33..41].copy_from_slice(&input[120..128]);
                scratch[48..64].copy_from_slice(&input[..16]);
                roster.resolve_signer(epoch, expected, &mut scratch);
                scratch
            },
            |keys| {
                self.0
                    .get(&keys.outer)
                    .is_some_and(|g| g.pairs.contains_key(&keys.nested))
            },
            output,
        )?;
        // The stable pair hit excludes vacancy and the pending-vote limit.
        let group = self.0.get_mut(&prepared.keys.outer)?;
        let store = group.pairs.get_mut(&prepared.keys.nested)?;
        let weights = roster
            .0
            .get(&epoch)?
            .iter()
            .map(|(key, (_, stakes))| (*key, stakes.weight()))
            .collect();
        prepared.apply_active_snapshot(&mut group.selection, store, Some(&weights), output)
    }
}

impl WithdrawalTracker {
    /// Bridge call at 0x44d73c1 through the recovery result and roster update.
    /// Supply Keccak-256, compact secp256k1 recovery (uncompressed X || Y
    /// without the prefix, None on parse or recovery failure), and the
    /// opaque error constructor at 0x14cca30. The latter returns a handle,
    /// distinct from the error kind. The registry and scratch preconditions
    /// are those of process_roster_withdrawal.
    #[allow(clippy::too_many_arguments)]
    pub fn process_signed_withdrawal(
        &mut self,
        input: &[u8; 128],
        expected: &[u8; 20],
        mode: u8,
        registry: &BTreeMap<u8, BTreeMap<u128, [u8; 20]>>,
        keccak: impl Fn(&[u8]) -> [u8; 32],
        curve: impl FnOnce(&[u8; 64], u8, &[u8; 32]) -> Option<[u8; 64]>,
        error: impl FnOnce(u8) -> u64,
        active: (&crate::WithdrawalRoster, u64),
        scratch: [u8; 112],
        output: &mut [u8; 112],
    ) -> Option<SelectionUpdate> {
        self.process_roster_withdrawal(
            input,
            expected,
            mode,
            registry,
            &keccak,
            |aux, digest| {
                let id = match aux[64] {
                    0 | 27 => Some(0),
                    1 | 28 => Some(1),
                    v @ 35.. => Some(1 ^ (v & 1)),
                    _ => None,
                };
                let mut reply = [0; 21];
                let kind = if let Some(id) = id {
                    let mut compact: [u8; 64] = aux[..64].try_into().unwrap();
                    compact[..32].reverse();
                    compact[32..].reverse();
                    if let Some(point) = curve(&compact, id, digest) {
                        reply[1..].copy_from_slice(&keccak(&point)[12..]);
                        return reply;
                    }
                    3
                } else {
                    6
                };
                reply[0] = 1;
                reply[8..16].copy_from_slice(&error(kind).to_le_bytes());
                reply
            },
            active,
            scratch,
            output,
        )
    }
}
