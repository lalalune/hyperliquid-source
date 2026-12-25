//! Exchange slot 8 (`bridge2`) in the #115 named checkpoint.
//!
//! The field stores the five vote maps themselves, including undecided rows.
//! No bridge operation or signature verification is performed here.
//! See RE-009-node115-abci-bridge-checkpoint for reader and writer replays.

use std::collections::BTreeMap;

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::GuardError;
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Unexpected};
use super::super::state_trackers::{Float, Seconds};
use super::exchange::{Keys, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

named_record!(Bridge2 {
    eth_id_to_deposit_votes: Tracker<EventId, DepositVote, DepositVoters, DepositHeader> = "eth_id_to_deposit_votes",
    finished_deposits_data: BTreeMap<EventId, FinishedDeposit> = "finished_deposits_data",
    dvp: Vec<(DateTime, EventId)> = "dvp",
    dvpd: Seconds = "dvpd",
    dvs: BTreeMap<User, DepositStats> = "dvs",
    lfd: Option<DateTime> = "lfd",
    withdrawal_signatures: Tracker<UserNonce, WithdrawalVote, Voters<Signature>> = "withdrawal_signatures",
    withdrawal_finalized_votes: Tracker<UserNonce, FixedWord, Voters> = "withdrawal_finalized_votes",
    finished_withdrawal_to_time: BTreeMap<UserNonce, DateTime> = "finished_withdrawal_to_time",
    validator_set_signatures: Tracker<u64, Unit, Voters<Signature>> = "validator_set_signatures",
    validator_set_finalized_votes: Tracker<u64, Unit, Voters> = "validator_set_finalized_votes",
    bal: u64 = "bal",
    last_pruned_deposit_block_number: u64 = "last_pruned_deposit_block_number",
    oaw: bool = "oaw",
    r: Reserve = "r",
});

// The wire key order is also the comparison order. In memory the tag e
// follows the 32-byte h, and the nonce precedes the user.
named_record!(
    #[derive(Ord, PartialOrd)]
    EventId {
        block_number: u64 = "b",
        tx_index: u64 = "t",
        event: Event = "e",
        event_index: u64 = "i",
        tx_hash: FixedWord = "h",
    }
);

named_record!(
    #[derive(Ord, PartialOrd)]
    UserNonce {
        user: User = "u",
        nonce: u64 = "n",
    }
);

named_record!(FinishedDeposit {
    user: User = "u",
    usd: u64 = "s",
    time: DateTime = "t",
});

named_record!(DepositStats {
    ms: Option<DateTime> = "ms" or None,
    nv: u64 = "nv" or 0,
    ne: u64 = "ne" or 0,
});

named_record!(DepositHeader {
    q: Float = "q",
    i: Float = "i",
});

named_record!(
    #[derive(Ord, PartialOrd)]
    DepositVote {
        user: User = "user",
        usd: u64 = "usd",
    }
);

named_record!(
    #[derive(Ord, PartialOrd)]
    WithdrawalVote {
        destination: User = "destination",
        usd: u64 = "usd",
    }
);

named_record!(DepositVoters {
    vks: BTreeMap<FixedWord, Unit> = "vks",
    hvs: BTreeMap<User, Unit> = "hvs",
});

named_record!(Voters<S = Unit> {
    vks: BTreeMap<FixedWord, S> = "vks",
    hvs: Empty = "hvs",
});

named_record!(Signature {
    r: Quantity = "r",
    s: Quantity = "s",
    v: SignatureByte = "v",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignatureByte(pub u8);

impl Value for SignatureByte {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let n = u64::read(c, byte)?;
        u8::try_from(n)
            .map(Self)
            .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(n)).into())
    }
}

impl Encode for SignatureByte {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        u64::from(self.0).encode(w)
    }
}

/// Every tracker has the same three fields. Only the deposit tracker has
/// a nonempty header and permits members of the second voter map.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tracker<K, V, R, H = Empty> {
    pub name: String,
    pub hsc: H,
    pub i: BTreeMap<K, VoteState<V, R>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VoteState<V, R> {
    pub qst: Quorum<V>,
    pub vts: BTreeMap<V, R>,
}

impl<K: Value + Ord, V: Value + Ord, R: Value, H: Value> Value for Tracker<K, V, R, H> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x83)?;
        Ok(Self {
            name: field(c, "name")?,
            hsc: field(c, "hsc")?,
            i: field(c, "i")?,
        })
    }
}

impl<K: Encode, V: Encode, R: Encode, H: Encode> Encode for Tracker<K, V, R, H> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([("name", &self.name), ("hsc", &self.hsc), ("i", &self.i)])
    }
}

impl<V: Value + Ord, R: Value> Value for VoteState<V, R> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x82)?;
        Ok(Self {
            qst: field(c, "qst")?,
            vts: field(c, "vts")?,
        })
    }
}

impl<V: Encode, R: Encode> Encode for VoteState<V, R> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.record([("qst", &self.qst), ("vts", &self.vts)])
    }
}

fn marker(c: &mut Cursor<'_>, expected: u8) -> Result<(), GuardError> {
    let m = c.take(1)?[0];
    if m != expected {
        return Err(ScalarError::Marker(m).into());
    }
    Ok(())
}

fn field<T: Value>(c: &mut Cursor<'_>, key: &'static str) -> Result<T, GuardError> {
    if text(c)? != key {
        return Err(GuardError::MissingField(key));
    }
    T::read(c, None)
}

/// A vote or voter value encoded as nil, including the payload of Q(nil).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Unit;

impl Value for Unit {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0xc0)?;
        Ok(Self)
    }
}

impl Encode for Unit {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.nil()
    }
}

/// Unit tracker header or a voter collection with no admitted keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Empty;

impl Value for Empty {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x90)?;
        Ok(Self)
    }
}

impl Encode for Empty {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.array(0)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Quorum<V> {
    N,
    Q(V),
}

impl<V: Value> Value for Quorum<V> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            c.at += 1;
            Ok(Self::Q(field(c, "Q")?))
        } else if text(c)? == "N" {
            Ok(Self::N)
        } else {
            Err(GuardError::UnknownVariant)
        }
    }
}

impl<V: Encode> Encode for Quorum<V> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::N => w.text("N"),
            Self::Q(v) => w.record([("Q", v)]),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reserve {
    B,
    C { i: u64, a: u64 },
}

impl Value for Reserve {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            c.at += 1;
            if text(c)? != "c" {
                return Err(GuardError::UnknownVariant);
            }
            marker(c, 0x82)?;
            Ok(Self::C {
                i: field(c, "i")?,
                a: field(c, "a")?,
            })
        } else if text(c)? == "b" {
            Ok(Self::B)
        } else {
            Err(GuardError::UnknownVariant)
        }
    }
}

impl Encode for Reserve {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::B => w.text("b"),
            Self::C { i, a } => {
                w.map(1)?;
                w.text("c")?;
                w.record([("i", i), ("a", a)])
            }
        }
    }
}

/// Declaration order is significant when two event IDs have equal b and t.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Event {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

const EVENTS: [(Event, &str); 6] = [
    (Event::Deposit, "Deposit"),
    (Event::InvalidatedWithdrawal, "InvalidatedWithdrawal"),
    (Event::RequestedWithdrawal, "RequestedWithdrawal"),
    (Event::FinalizedWithdrawal, "FinalizedWithdrawal"),
    (
        Event::FinalizedValidatorSetUpdate,
        "FinalizedValidatorSetUpdate",
    ),
    (
        Event::RequestedValidatorSetUpdateEvent,
        "RequestedValidatorSetUpdateEvent",
    ),
];

impl Value for Event {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let name = text(c)?;
        EVENTS
            .iter()
            .find_map(|&(event, key)| (key == name).then_some(event))
            .ok_or(GuardError::UnknownVariant)
    }
}

impl Encode for Event {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(EVENTS[*self as usize].1)
    }
}

/// Big-endian bytes. A validator key or hash is always 64 hex digits.
/// The r and s quantities instead use the shortest representation.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct HexWord<const PADDED: bool>(pub [u8; 32]);
pub type FixedWord = HexWord<true>;
pub type Quantity = HexWord<false>;

impl<const PADDED: bool> Value for HexWord<PADDED> {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let digits = text(c)?.strip_prefix("0x").ok_or(GuardError::HexLength)?;
        if digits.is_empty()
            || digits.len() > 64
            || (PADDED && digits.len() != 64)
            || (!PADDED && digits.len() > 1 && digits.starts_with('0'))
        {
            return Err(GuardError::HexLength);
        }
        let mut word = [0; 32];
        for (i, byte) in digits.bytes().enumerate() {
            let value = match byte {
                b'0'..=b'9' => byte - b'0',
                b'a'..=b'f' => byte - b'a' + 10,
                _ => return Err(GuardError::HexChar(char::from(byte), i)),
            };
            let pos = 64 - digits.len() + i;
            word[pos / 2] |= value << (4 * (1 - pos % 2));
        }
        Ok(Self(word))
    }
}

impl<const PADDED: bool> Encode for HexWord<PADDED> {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        const DIGITS: &[u8] = b"0123456789abcdef";
        let mut text = String::with_capacity(66);
        text.push_str("0x");
        for byte in self.0 {
            for digit in [byte >> 4, byte & 15] {
                if PADDED || digit != 0 || text.len() > 2 {
                    text.push(char::from(DIGITS[usize::from(digit)]));
                }
            }
        }
        if text.len() == 2 {
            text.push('0');
        }
        w.text(&text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!(
                "../../../../../research/work-items/RE-009-node115-abci-bridge-checkpoint/",
                $file
            ))
        };
    }

    const POPULATED: &[u8] = fixture!("populated-8.rmp");
    const ALTERNATE: &[u8] = fixture!("alternate-8.rmp");

    fn read(bytes: &[u8]) -> Result<Bridge2, GuardError> {
        let mut c = Cursor { bytes, at: 0 };
        let value = Bridge2::read(&mut c, None)?;
        if c.at != bytes.len() {
            return Err(GuardError::Desync(bytes.len() - c.at));
        }
        Ok(value)
    }

    fn encode(value: &Bridge2) -> Vec<u8> {
        let mut out = Vec::new();
        value.encode(&mut Writer(&mut out)).unwrap();
        out
    }

    fn replay(bytes: &[u8]) -> Bridge2 {
        let mut c = Cursor { bytes, at: 0 };
        let value = Bridge2::read(&mut c, None).unwrap();
        assert_eq!(c.at, bytes.len());
        assert_eq!(encode(&value), bytes);
        value
    }

    #[test]
    fn populated_vote_maps_include_each_distinct_payload() {
        let b = replay(POPULATED);
        assert_eq!(b.r, Reserve::C { i: 1, a: 2 });
        assert_eq!(b.lfd, Some(b.dvp[0].0));
        assert_eq!(b.dvp[0].1.event_index, 3);
        let (id, finished) = b.finished_deposits_data.first_key_value().unwrap();
        assert_eq!(
            (id.event_index, finished.usd, finished.user),
            (2, 5, User([5; 20]))
        );

        let (id, votes) = b.eth_id_to_deposit_votes.i.first_key_value().unwrap();
        assert_eq!((id.block_number, id.tx_index, id.event_index), (6, 7, 1));
        let vote = DepositVote {
            user: User([2; 20]),
            usd: 9,
        };
        let members = &votes.vts[&vote];
        assert_eq!(votes.qst, Quorum::Q(vote));
        assert_eq!(members.vks[&HexWord([3; 32])], Unit);
        assert_eq!(members.hvs[&User([5; 20])], Unit);

        let (request, votes) = b.withdrawal_signatures.i.first_key_value().unwrap();
        assert_eq!((request.user, request.nonce), (User([4; 20]), 3));
        let (vote, signed) = votes.vts.first_key_value().unwrap();
        assert_eq!((vote.destination, vote.usd), (User([5; 20]), 8));
        let sig = &signed.vks[&HexWord([3; 32])];
        assert_eq!(sig.r.0[31], 1);
        assert_eq!(&sig.s.0[30..], &[1, 0x23]);
        assert_eq!(sig.v.0, 28);
        let finalized = b.withdrawal_finalized_votes.i.values().next().unwrap();
        assert_eq!(finalized.qst, Quorum::Q(HexWord([2; 32])));
        assert_eq!(
            b.validator_set_signatures.i[&5].vts[&Unit].vks[&HexWord([3; 32])],
            *sig
        );
        let votes = &b.validator_set_finalized_votes.i[&6];
        assert_eq!(votes.qst, Quorum::Q(Unit));
        assert_eq!(votes.vts[&Unit].vks[&HexWord([3; 32])], Unit);
    }

    #[test]
    fn binary64_widths_sparse_stats_and_signature_bounds() {
        let alt = replay(ALTERNATE);
        assert_eq!(alt.r, Reserve::B);
        assert_eq!(alt.bal, u64::MAX);
        assert_eq!(alt.lfd, None);
        assert_eq!(alt.dvpd.0, (-0.0f64).to_bits());
        assert_eq!(alt.eth_id_to_deposit_votes.hsc.q.0, 0x7ff0_0000_0000_0001);
        assert_eq!(alt.eth_id_to_deposit_votes.hsc.i.0, 0xfff8_0000_0000_1234);
        assert_eq!(alt.withdrawal_finalized_votes.name, "é".repeat(16));
        let b = replay(fixture!("limits-8.rmp"));
        assert_eq!(b.dvpd.0, 1);
        assert_eq!(b.dvs.len(), 8);
        for i in 0..8 {
            let stat = &b.dvs[&User([i + 1; 20])];
            assert_eq!(stat.ms.is_some(), i & 4 != 0);
            assert_eq!(stat.nv, u64::from(i & 2 != 0));
            assert_eq!(stat.ne, if i & 1 == 0 { 0 } else { u64::MAX });
        }
        assert_eq!(b.lfd.unwrap().nanoseconds, 1_123_456_789);
        let votes = &b.validator_set_signatures.i[&u64::MAX];
        assert_eq!(votes.qst, Quorum::N);
        let sig = &votes.vts[&Unit].vks[&HexWord([3; 32])];
        assert_eq!((sig.r.0, sig.s.0, sig.v.0), ([0; 32], [255; 32], 255));
        assert_eq!(b.validator_set_finalized_votes.i.len(), 16);
    }

    #[test]
    fn sorted_maps_and_queue_order_are_independent() {
        let b = replay(fixture!("events-8.rmp"));
        let keys: Vec<_> = b.eth_id_to_deposit_votes.i.keys().collect();
        assert_eq!(keys.len(), 10);
        assert_eq!((keys[0].tx_hash.0[0], keys[1].tx_hash.0[0]), (1, 2));
        assert_eq!(keys[2].event_index, 2);
        for (k, (event, _)) in keys[2..8].iter().zip(EVENTS) {
            assert_eq!(k.event, event);
        }
        assert_eq!((keys[8].tx_index, keys[9].block_number), (2, 2));
        assert_eq!((&b.dvp[0].1, &b.dvp[1].1), (keys[9], keys[8]));

        let b = replay(fixture!("votes-8.rmp"));
        let rows: Vec<_> = b
            .finished_withdrawal_to_time
            .keys()
            .map(|k| (k.user.0[0], k.nonce))
            .collect();
        assert_eq!(rows, [(3, 1), (3, 2), (4, 1)]);
        let votes = b.eth_id_to_deposit_votes.i.values().next().unwrap();
        assert_eq!(votes.qst, Quorum::N);
        let (vote, members) = votes.vts.last_key_value().unwrap();
        assert_eq!((vote.user.0[0], vote.usd), (4, 1));
        let (first_key, _) = members.vks.first_key_value().unwrap();
        let (first_member, _) = members.hvs.first_key_value().unwrap();
        assert_eq!((first_key.0[0], first_key.0[31]), (0, 0xff));
        assert_eq!(*first_member, User([7; 20]));
    }

    #[test]
    fn typed_edits_change_only_the_selected_values() {
        let mut b = replay(POPULATED);
        b.oaw = false;
        let changed = encode(&b);
        let diff: Vec<_> = POPULATED
            .iter()
            .zip(&changed)
            .filter(|(a, b)| a != b)
            .collect();
        assert_eq!(diff, [(&0xc3, &0xc2)]);
        assert_eq!(read(&changed).unwrap(), b);
        b.validator_set_finalized_votes.i.get_mut(&6).unwrap().qst = Quorum::N;
        b.dvs.get_mut(&User([7; 20])).unwrap().nv = 0;
        let changed_again = encode(&b);
        assert!(changed_again.len() < changed.len());
        assert_eq!(read(&changed_again).unwrap(), b);
        b.dvpd = Seconds(f64::INFINITY.to_bits());
        assert!(b.encode(&mut Writer(&mut Vec::new())).is_err());
    }

    fn hex(s: &str) -> Vec<u8> {
        if s == "-" {
            return vec![];
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn refuse_malformed_or_noncanonical_named_edits() {
        let controls = std::str::from_utf8(fixture!("controls.tsv")).unwrap();
        let mut refused = 0;
        let mut rewritten = 0;
        for row in controls.lines().skip(1) {
            let parts: Vec<_> = row.split('\t').collect();
            let (name, at) = (parts[0], parts[1].parse::<usize>().unwrap());
            let (old, new) = (hex(parts[2]), hex(parts[3]));
            let mut bytes = POPULATED.to_vec();
            assert_eq!(&bytes[at..at + old.len()], old);
            bytes.splice(at..at + old.len(), new);
            let result = read(&bytes);
            if parts[4] == "rewrite" {
                // The local API also refuses reader spellings that #115
                // accepts and rewrites. Check the same re-encoding guard.
                if let Ok(value) = result {
                    let out = encode(&value);
                    assert_ne!(out, bytes, "{name}");
                    let mut expected = read(POPULATED).unwrap();
                    match name {
                        "default-stat" => expected.dvs.get_mut(&User([7; 20])).unwrap().nv = 0,
                        "unknown-default" => expected.oaw = false,
                        _ => {}
                    }
                    assert_eq!(value, expected, "{name}");
                }
                rewritten += 1;
            } else {
                assert!(result.is_err(), "{name}");
                refused += 1;
            }
        }
        assert_eq!((refused, rewritten), (23, 9));
        assert!(read(&[0xc0]).is_err());
        for bytes in [POPULATED, ALTERNATE] {
            for end in 0..bytes.len() {
                assert!(read(&bytes[..end]).is_err(), "prefix {end}");
            }
            assert_eq!(read(&[bytes, &[0]].concat()), Err(GuardError::Desync(1)));
        }
    }
}
