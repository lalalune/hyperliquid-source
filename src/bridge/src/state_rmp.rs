//! MessagePack bytes of the whole Bridge2 state, as the #115 serializer `0x44d2370` writes them.
//!
//! Grounded in `research/work-items/RE-011-i3917-bridge-state-rmp`, which runs `0x44d2370` on the
//! target bytes. The state is one map (`0x8f`, struct-map mode) or array (`0x9f`) of 15 members in
//! the order of [`crate::serialize::StateField`]. All five tracker vote maps (`i`) are written row
//! by row from the crate's maps (`RE-011-i3917-bridge-deposit-votes-rmp`,
//! `RE-011-i3917-bridge-withdrawal-signatures-rmp`,
//! `RE-011-i3917-bridge-withdrawal-finalized-votes-rmp`,
//! `RE-011-i3917-bridge-validator-set-vote-maps-rmp`; see [`deposit_vote_rows`],
//! [`withdrawal_signature_rows`], [`withdrawal_finalized_vote_rows`],
//! [`validator_set_signature_rows`] and [`validator_set_finalized_vote_rows`]). The two finished
//! maps are written as arrays of `[key, value]` pairs in key order (`0x41682a0`, `0x44f7d10`); this
//! order is the crate's `Ord` of the keys, and that it is the order #115 keeps its rows in is not
//! checked here.

use crate::dvp::{encode_dvp_msgpack, time_text};
use crate::dvs::encode_dvs_msgpack;
use crate::eth_event::{encode_0x_hex, put_array_len, put_str, put_uint};
use crate::{
    Bridge2State, BridgeRequestKey, DepositVotePayload, EthEventId, EthEventKey,
    Node115BridgeEvent, ValidatorKey,
};

/// The member `r` (state +0). Tag word 1 is `C` (`0x44f9c12`); any other tag is the unit variant
/// `B`, written as the string `"b"`. `C` is written as a one-entry map `{"c": {i, a}}` with `i` at
/// +8 and `a` at +0x10. What the member means, and which variant a new state holds, are not known.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StateR {
    #[default]
    B,
    C { i: u64, a: u64 },
}

/// `0x4199450`: the marker `0xcb` and the eight bytes of the value in big-endian order, for every
/// value (no narrowing to `f32`; NaN payloads and the sign of zero are kept).
pub fn put_f64(out: &mut Vec<u8>, value: f64) {
    out.push(0xcb);
    out.extend_from_slice(&value.to_bits().to_be_bytes());
}

fn key(out: &mut Vec<u8>, named: bool, name: &str) {
    if named {
        put_str(out, name.as_bytes());
    }
}

/// Tracker struct up to the key `i`; the caller writes the vote map. `hsc` is the pair `q`, `i` of
/// the deposit tracker (`0x420ccf0`) and a unit struct (an empty array) in the other four.
fn tracker_head(out: &mut Vec<u8>, named: bool, name: &str, hsc: Option<(f64, f64)>) {
    out.push(if named { 0x83 } else { 0x93 });
    key(out, named, "name");
    put_str(out, name.as_bytes());
    key(out, named, "hsc");
    match hsc {
        Some((q, i)) => {
            out.push(if named { 0x82 } else { 0x92 });
            key(out, named, "q");
            put_f64(out, q);
            key(out, named, "i");
            put_f64(out, i);
        }
        None => out.push(0x90),
    }
    key(out, named, "i");
}

/// The vote of `withdrawal_signatures` (`0x44d6240`, 32 bytes: `usd` at +0, `destination` at +8),
/// written `{destination, usd}`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct WithdrawalVote {
    pub destination: [u8; 20],
    pub usd: u64,
}

/// One row of a vote map keyed by withdrawal request: the `UniqueKeyState` at row +0x20 (0x48
/// bytes). `qst` writes `"N"` or `{"Q": vote}`; `vts` holds per vote the `vks` rows (32-byte key,
/// value `S`). The `hvs` map of each ValueState is always written empty: its rows have the
/// uninhabited `NoVoter` key (`0x4191d40` fails on any row).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UniqueKeyState<V, S> {
    pub qst: Option<V>,
    pub vts: Vec<(V, Vec<(ValidatorKey, S)>)>,
}

impl<V, S> Default for UniqueKeyState<V, S> {
    fn default() -> Self {
        Self { qst: None, vts: Vec::new() }
    }
}

/// `withdrawal_signatures` (`0x3680740`): `qst` tag word at +0 (1 is `N`) with the vote at +8, `vts`
/// at +0x28; the `vks` value is the 65-byte signature (`r` and `s` as little-endian U256 limbs, then
/// `v`).
pub type WithdrawalSignatureState = UniqueKeyState<WithdrawalVote, [u8; 65]>;

/// `withdrawal_finalized_votes` (`0x367e750`): `vts` at +0, `qst` tag byte at +0x20 (1 is `N`) with
/// the 32-byte transaction hash at +0x21; the `vks` value is `()` (rows of 32 bytes, written nil).
pub type FinalizedVoteState = UniqueKeyState<[u8; 32], ()>;

/// `validator_set_signatures` (`0x36811f0`): `vts` at +0, `qst` tag byte at +0x20 (1 is `N`); the
/// vote is `()` (written nil, also as the `Q` payload), so `vts` has at most one row (0x40 bytes:
/// the ValueState at +0); the `vks` value is the 65-byte signature.
pub type ValidatorSetSignatureState = UniqueKeyState<(), [u8; 65]>;

/// `validator_set_finalized_votes` (`0x367ee80`): as [`ValidatorSetSignatureState`] with unit `vks`
/// values (voters only).
pub type ValidatorSetVoteState = UniqueKeyState<(), ()>;

/// Votes on one reported deposit (`0x367ba50`): `vks` (validator keys, `0x415e1e0`) and `hvs`
/// (20-byte deposit member addresses, `0x414fbb0`), each serialized as `[key_hex, nil]`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositVoteValueState {
    pub vks: Vec<ValidatorKey>,
    pub hvs: Vec<[u8; 20]>,
}

/// One row value of `eth_id_to_deposit_votes` (`0x3682ea0`, 0x48 bytes): `qst` tag word at +0 (1 is
/// `N`, 0 is `Q` with the 32-byte `DepositVotePayload` at +8) and `vts` L1Map at +0x28 (`0x4173a70`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DepositVoteState {
    pub qst: Option<DepositVotePayload>,
    pub vts: Vec<(DepositVotePayload, DepositVoteValueState)>,
}

/// How the key of a vote-map row is written.
pub trait VoteMapKey {
    fn put(&self, out: &mut Vec<u8>, named: bool);
}

impl VoteMapKey for EthEventId {
    /// `0x41d2550` -> `0x44d3300`: `{b, t, e, i, h}`.
    fn put(&self, out: &mut Vec<u8>, named: bool) {
        self.encode_msgpack(named, out);
    }
}

impl VoteMapKey for BridgeRequestKey {
    /// `0x41d30c0`: `{u, n}`.
    fn put(&self, out: &mut Vec<u8>, named: bool) {
        out.push(if named { 0x82 } else { 0x92 });
        key(out, named, "u");
        put_str(out, encode_0x_hex(&self.address).as_bytes());
        key(out, named, "n");
        put_uint(out, self.word);
    }
}

impl VoteMapKey for u64 {
    /// `0x41ce7d0`: the epoch as an unsigned integer.
    fn put(&self, out: &mut Vec<u8>, _named: bool) {
        put_uint(out, *self);
    }
}

/// How a vote or a `vks` value is written.
pub trait VoteRmp {
    fn put(&self, out: &mut Vec<u8>, named: bool);
}

impl VoteRmp for WithdrawalVote {
    /// `0x44d6240`.
    fn put(&self, out: &mut Vec<u8>, named: bool) {
        out.push(if named { 0x82 } else { 0x92 });
        key(out, named, "destination");
        put_str(out, encode_0x_hex(&self.destination).as_bytes());
        key(out, named, "usd");
        put_uint(out, self.usd);
    }
}

impl VoteRmp for DepositVotePayload {
    /// `0x44d39a0`: `{user, usd}` (`user` at +8, `usd` at +0).
    fn put(&self, out: &mut Vec<u8>, named: bool) {
        out.push(if named { 0x82 } else { 0x92 });
        key(out, named, "user");
        put_str(out, encode_0x_hex(&self.user).as_bytes());
        key(out, named, "usd");
        put_uint(out, self.usd);
    }
}

impl VoteRmp for [u8; 32] {
    /// impl-serde `H256`: `0x` and 64 hex digits in byte order (`0x367e750`, `0x414b670`).
    fn put(&self, out: &mut Vec<u8>, _named: bool) {
        put_str(out, encode_0x_hex(self).as_bytes());
    }
}

impl VoteRmp for [u8; 65] {
    /// `0x46e1500`: `{r, s, v}`.
    fn put(&self, out: &mut Vec<u8>, named: bool) {
        out.push(if named { 0x83 } else { 0x93 });
        key(out, named, "r");
        put_u256(out, &self[..32]);
        key(out, named, "s");
        put_u256(out, &self[32..64]);
        key(out, named, "v");
        put_uint(out, u64::from(self[64]));
    }
}

impl VoteRmp for () {
    /// A unit value: nil.
    fn put(&self, out: &mut Vec<u8>, _named: bool) {
        out.push(0xc0);
    }
}

/// U256 limbs stored little endian (`0x41fa1b0`): `"0x"` and the big-endian value in lowercase
/// hex without leading zeros (`"0x0"` for zero).
fn put_u256(out: &mut Vec<u8>, le: &[u8]) {
    let be: Vec<u8> = le.iter().rev().copied().collect();
    let text = encode_0x_hex(&be);
    let digits = text[2..].trim_start_matches('0');
    let text = format!("0x{}", if digits.is_empty() { "0" } else { digits });
    put_str(out, text.as_bytes());
}

/// A vote map keyed by withdrawal request (`0x4186fd0`, `0x41625c0`): see [`encode_vote_map`].
pub fn encode_request_vote_map<V: VoteRmp, S: VoteRmp>(
    rows: &[(BridgeRequestKey, UniqueKeyState<V, S>)],
    named: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    encode_vote_map(rows, named, out)
}

/// A tracker vote map (`0x4186fd0`, `0x41625c0`, `0x4160910`, `0x41964c0`): an array of
/// `[key, {qst, vts}]` pairs; `vts` an array of `[vote, {vks, hvs}]`; `vks` an array of
/// `[key, value]`, the key as `0x` and 64 hex digits (`0x41cf830`).
pub fn encode_vote_map<K: VoteMapKey, V: VoteRmp, S: VoteRmp>(
    rows: &[(K, UniqueKeyState<V, S>)],
    named: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    put_array_len(out, u32::try_from(rows.len()).ok()?);
    for (row_key, state) in rows {
        out.push(0x92);
        row_key.put(out, named);
        out.push(if named { 0x82 } else { 0x92 });
        key(out, named, "qst");
        match &state.qst {
            None => put_str(out, b"N"),
            Some(vote) => {
                out.push(0x81);
                put_str(out, b"Q");
                vote.put(out, named);
            }
        }
        key(out, named, "vts");
        put_array_len(out, u32::try_from(state.vts.len()).ok()?);
        for (vote, values) in &state.vts {
            out.push(0x92);
            vote.put(out, named);
            out.push(if named { 0x82 } else { 0x92 });
            key(out, named, "vks");
            put_array_len(out, u32::try_from(values.len()).ok()?);
            for (validator, value) in values {
                out.push(0x92);
                put_str(out, encode_0x_hex(validator).as_bytes());
                value.put(out, named);
            }
            key(out, named, "hvs");
            out.push(0x90);
        }
    }
    Some(())
}

/// The vote map `i` of `eth_id_to_deposit_votes` (`0x4155130`): an array of
/// `[EthEventId, {qst, vts}]` pairs; `vts` an array of `[DepositVotePayload, {vks, hvs}]`;
/// `vks` an array of `[validator_key_hex, nil]` (`0x415e1e0`);
/// `hvs` an array of `[member_address_hex, nil]` (`0x414fbb0`).
pub fn encode_deposit_vote_map(
    rows: &[(EthEventId, DepositVoteState)],
    named: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    put_array_len(out, u32::try_from(rows.len()).ok()?);
    for (event_id, state) in rows {
        out.push(0x92);
        event_id.put(out, named);
        out.push(if named { 0x82 } else { 0x92 });
        key(out, named, "qst");
        match &state.qst {
            None => put_str(out, b"N"),
            Some(vote) => {
                out.push(0x81);
                put_str(out, b"Q");
                vote.put(out, named);
            }
        }
        key(out, named, "vts");
        put_array_len(out, u32::try_from(state.vts.len()).ok()?);
        for (vote, voters) in &state.vts {
            out.push(0x92);
            vote.put(out, named);
            out.push(if named { 0x82 } else { 0x92 });
            key(out, named, "vks");
            put_array_len(out, u32::try_from(voters.vks.len()).ok()?);
            for validator in &voters.vks {
                out.push(0x92);
                put_str(out, encode_0x_hex(validator).as_bytes());
                out.push(0xc0);
            }
            key(out, named, "hvs");
            put_array_len(out, u32::try_from(voters.hvs.len()).ok()?);
            for member in &voters.hvs {
                out.push(0x92);
                put_str(out, encode_0x_hex(member).as_bytes());
                out.push(0xc0);
            }
        }
    }
    Some(())
}

/// The `eth_id_to_deposit_votes` rows of `state`, in `EthEventKey` order. Each entry of
/// [`crate::DepositTracker`] becomes one #115 row: `qst` is `Q` with the decided payload
/// (`0x368dded` / `0x3688223`) or `N` while undecided; `vts` holds each reported
/// [`DepositVotePayload`] in key order with its sorted `vks` validator keys and `hvs` deposit
/// member addresses. Returns `None` if an `EthEventKey` carries an unknown event tag.
pub fn deposit_vote_rows(state: &Bridge2State) -> Option<Vec<(EthEventId, DepositVoteState)>> {
    state
        .eth_id_to_deposit_votes
        .entries
        .iter()
        .map(|(event_key, entry)| {
            let id = event(event_key)?;
            let vts = entry
                .votes
                .iter()
                .map(|(payload, voters)| {
                    (
                        payload.clone(),
                        DepositVoteValueState {
                            vks: voters.validators.iter().copied().collect(),
                            hvs: voters.members.iter().copied().collect(),
                        },
                    )
                })
                .collect();
            Some((
                id,
                DepositVoteState {
                    qst: entry.decided.clone(),
                    vts,
                },
            ))
        })
        .collect()
}

/// The vote map `i` of `withdrawal_signatures` (`0x4186fd0`).
pub fn encode_withdrawal_signature_map(
    rows: &[(BridgeRequestKey, WithdrawalSignatureState)],
    named: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    encode_request_vote_map(rows, named, out)
}

/// The `withdrawal_signatures` rows of `state`, in key order. Each signature map of the crate is
/// one #115 row: `qst` is `Q` with the vote of the pending withdrawal once it is `signed` (the
/// quorum store `0x368b49d` writes tag 0 and the 32-byte vote at +8), `N` before; `vts` holds that
/// one vote with the crate's signatures, sorted by key, or nothing while there are none (the crate
/// refuses signatures for any other destination or amount). `None` when a row has no pending
/// withdrawal. That #115 keeps exactly these rows after the same actions is not checked here.
pub fn withdrawal_signature_rows(state: &Bridge2State) -> Option<Vec<(BridgeRequestKey, WithdrawalSignatureState)>> {
    state
        .withdrawal_signatures
        .iter()
        .map(|(request, signatures)| {
            let pending = state.pending_withdrawals.get(request)?;
            let vote = WithdrawalVote { destination: pending.destination, usd: pending.usd };
            let vks: Vec<_> = signatures.iter().map(|(k, s)| (*k, *s)).collect();
            Some((
                request.clone(),
                WithdrawalSignatureState {
                    qst: pending.signed.then_some(vote),
                    vts: if vks.is_empty() { Vec::new() } else { vec![(vote, vks)] },
                },
            ))
        })
        .collect()
}

/// The `withdrawal_finalized_votes` rows of `state`, in key order: per request, the reported
/// transaction hashes with their voters, both sorted, and `qst` always `N`. The crate keeps no
/// quorum status here: the vote that completes a quorum removes the request
/// ([`Bridge2State::vote_withdrawal_finalized`]). That #115 keeps exactly these rows after the
/// same actions is not checked here.
pub fn withdrawal_finalized_vote_rows(state: &Bridge2State) -> Vec<(BridgeRequestKey, FinalizedVoteState)> {
    state
        .withdrawal_finalized_votes
        .iter()
        .map(|(request, hashes)| {
            let vts = hashes.iter().map(|(hash, voters)| (*hash, voters.iter().map(|v| (*v, ())).collect())).collect();
            (request.clone(), FinalizedVoteState { qst: None, vts })
        })
        .collect()
}

/// The `validator_set_signatures` rows of `state`, in epoch order: per round, `qst` is `Q` once the
/// round is `decided` and `N` before, and `vts` holds the one unit vote with the crate's signatures,
/// sorted by key, or nothing while there are none (a round opened by `0x3688f90`). That #115 keeps
/// exactly these rows after the same actions, and that its quorum sets the tag the crate's
/// `decided` stands for, is not checked here.
pub fn validator_set_signature_rows(state: &Bridge2State) -> Vec<(u64, ValidatorSetSignatureState)> {
    state
        .validator_set_signatures
        .iter()
        .map(|(epoch, round)| {
            let vks: Vec<_> = round.signatures.iter().map(|(k, s)| (*k, *s)).collect();
            let vts = if vks.is_empty() { Vec::new() } else { vec![((), vks)] };
            (*epoch, ValidatorSetSignatureState { qst: round.decided.then_some(()), vts })
        })
        .collect()
}

/// The `validator_set_finalized_votes` rows of `state`, in epoch order, joined as
/// [`validator_set_signature_rows`] with the voters as unit-valued `vks` rows.
pub fn validator_set_finalized_vote_rows(state: &Bridge2State) -> Vec<(u64, ValidatorSetVoteState)> {
    state
        .validator_set_finalized_votes
        .iter()
        .map(|(epoch, votes)| {
            let vks: Vec<_> = votes.voters.iter().map(|k| (*k, ())).collect();
            let vts = if vks.is_empty() { Vec::new() } else { vec![((), vks)] };
            (*epoch, ValidatorSetVoteState { qst: votes.decided.then_some(()), vts })
        })
        .collect()
}

fn time(out: &mut Vec<u8>, time: &crate::BridgeTime) -> Option<()> {
    put_str(out, time_text(time)?.as_bytes());
    Some(())
}

fn event(key: &EthEventKey) -> Option<EthEventId> {
    let name = node115_bridge_event_name_decoder::VARIANTS.get(usize::from(key.event_tag))?;
    Some(EthEventId {
        block_number: key.block_number,
        t: key.t,
        event_type: Node115BridgeEvent::from_bytes(name.as_bytes())?,
        log_index: key.log_index,
        tx_hash: key.tx_hash,
    })
}

/// `finished_deposits_data` (+0x160, 0x68-byte rows): `[EthEventId, {u, s, t}]` per row, with the
/// event at row +0, `s` (usd) at +0x40, `t` (time) at +0x48 and `u` (user) at +0x54.
fn finished_deposits(out: &mut Vec<u8>, state: &Bridge2State, named: bool) -> Option<()> {
    put_array_len(out, u32::try_from(state.finished_deposits_data.len()).ok()?);
    for (id, deposit) in &state.finished_deposits_data {
        out.push(0x92);
        event(id)?.encode_msgpack(named, out);
        out.push(if named { 0x83 } else { 0x93 });
        key(out, named, "u");
        put_str(out, encode_0x_hex(&deposit.payload.user).as_bytes());
        key(out, named, "s");
        put_uint(out, deposit.payload.usd);
        key(out, named, "t");
        time(out, &deposit.finalized_time)?;
    }
    Some(())
}

/// `finished_withdrawal_to_time` (+0x1a0, 0x30-byte rows): `[{u, n}, time]` per row, with `n`
/// (nonce) at row +0, `u` (user) at +8 and the time at +0x20.
fn finished_withdrawals(out: &mut Vec<u8>, state: &Bridge2State, named: bool) -> Option<()> {
    put_array_len(out, u32::try_from(state.finished_withdrawal_to_time.len()).ok()?);
    for (request, at) in &state.finished_withdrawal_to_time {
        out.push(0x92);
        out.push(if named { 0x82 } else { 0x92 });
        key(out, named, "u");
        put_str(out, encode_0x_hex(&request.address).as_bytes());
        key(out, named, "n");
        put_uint(out, request.word);
        time(out, at)?;
    }
    Some(())
}

/// Encode `state` as `0x44d2370` does (`named` is the serializer's struct-map flag). All 15 fields
/// and all 5 tracker vote maps are encoded. Returns `None` when a withdrawal signature row has no
/// pending withdrawal or a pending withdrawal has no signature row, or a time or event tag has no
/// text.
pub fn encode_bridge2_msgpack(state: &Bridge2State, named: bool) -> Option<Vec<u8>> {
    let votes = &state.eth_id_to_deposit_votes;
    let deposit_rows = deposit_vote_rows(state)?;
    // A pending withdrawal is kept by #115 only through its row in this vote map.
    if state.pending_withdrawals.keys().any(|request| !state.withdrawal_signatures.contains_key(request)) {
        return None;
    }
    let signature_rows = withdrawal_signature_rows(state)?;
    let names = &state.tracker_names;
    let mut out = Vec::with_capacity(512);
    out.push(if named { 0x8f } else { 0x9f });
    key(&mut out, named, "eth_id_to_deposit_votes");
    tracker_head(&mut out, named, &names[0], Some((votes.member_fraction, votes.hsc_i)));
    encode_deposit_vote_map(&deposit_rows, named, &mut out)?;
    key(&mut out, named, "finished_deposits_data");
    finished_deposits(&mut out, state, named)?;
    key(&mut out, named, "dvp");
    encode_dvp_msgpack(&state.dvp, named, &mut out)?;
    key(&mut out, named, "dvpd");
    put_f64(&mut out, state.dvpd);
    key(&mut out, named, "dvs");
    encode_dvs_msgpack(&state.dvs, named, &mut out)?;
    key(&mut out, named, "lfd");
    match &state.lfd {
        Some(at) => time(&mut out, at)?,
        None => out.push(0xc0),
    }
    key(&mut out, named, "withdrawal_signatures");
    tracker_head(&mut out, named, &names[1], None);
    encode_withdrawal_signature_map(&signature_rows, named, &mut out)?;
    key(&mut out, named, "withdrawal_finalized_votes");
    tracker_head(&mut out, named, &names[2], None);
    encode_request_vote_map(&withdrawal_finalized_vote_rows(state), named, &mut out)?;
    key(&mut out, named, "finished_withdrawal_to_time");
    finished_withdrawals(&mut out, state, named)?;
    key(&mut out, named, "validator_set_signatures");
    tracker_head(&mut out, named, &names[3], None);
    encode_vote_map(&validator_set_signature_rows(state), named, &mut out)?;
    key(&mut out, named, "validator_set_finalized_votes");
    tracker_head(&mut out, named, &names[4], None);
    encode_vote_map(&validator_set_finalized_vote_rows(state), named, &mut out)?;
    key(&mut out, named, "bal");
    put_uint(&mut out, state.bal);
    key(&mut out, named, "last_pruned_deposit_block_number");
    put_uint(&mut out, state.last_pruned_deposit_block_number);
    key(&mut out, named, "oaw");
    out.push(if state.oaw { 0xc3 } else { 0xc2 });
    key(&mut out, named, "r");
    match state.r {
        StateR::B => put_str(&mut out, b"b"),
        StateR::C { i, a } => {
            out.push(0x81);
            put_str(&mut out, b"c");
            out.push(if named { 0x82 } else { 0x92 });
            key(&mut out, named, "i");
            put_uint(&mut out, i);
            key(&mut out, named, "a");
            put_uint(&mut out, a);
        }
    }
    Some(out)
}
