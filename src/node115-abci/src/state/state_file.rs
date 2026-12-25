//! Framing reader for a node #115 `abci_state` MessagePack file.
//!
//! The file holds `AbciStateDe { exchange }` (`struct AbciStateDe with 1
//! element`). The root is read by the verified root visitor in
//! [`super::restore`] (0x3266520, 0x3266718). `Exchange` is a serde-derived
//! record of 59 fields whose name matcher (0x3bd7d50 bytes, 0x3bdb2b0 str,
//! `RE-010-node115-exchange-field-visitors`) maps the 59 names below and two
//! second names to 0..58 and anything else to 59, an ignored field. Its first
//! field `locus` is a 16-field record. All five copies of the Locus name
//! matcher (0x2a6d570, 0x2a6d7a0, 0x3bd38a0, 0x3bd3ad0, 0x5472fd0) map
//! `ctx` .. `msc` to 0..15 and anything else to 16, so the `aux` key that both
//! #115 writers append (`RE-009-node115-abci-closure/named-checkpoint`) is
//! read as an ignored field (`RE-012-i11358-state-file-framing`).
//!
//! Only the framing is read: each field is returned as its encoded bytes.
//! An absent field follows the #115 readers' `missing field` and
//! `invalid length` sites ([`EXCHANGE_ABSENT`], [`LOCUS_ABSENT`],
//! `RE-012-i11358-state-file-absent-fields`). The child codecs and how
//! integer keys are matched are not recovered from #115; see the packets for
//! what is inferred.

use super::restore::{
    CheckpointPrefix, CheckpointScalar, DecoderError, DecoderInput, RootDispatch, RootKey,
};
use node115_chain_name_codec::ChainName;
use node115_checkpoint_clock_text::ClockWords;

/// `Exchange` field names in matcher order. Index 0 is `locus`; index `i`
/// is root slot `i` (`RE-009-node115-checkpoint-to-root-slots`).
pub const EXCHANGE_FIELDS: [&str; 59] = [
    "locus",
    "perp_dexs",
    "spot_books",
    "agent_tracker",
    "funding_distribute_guard",
    "funding_update_guard",
    "sub_account_tracker",
    "allowed_liquidators",
    "bridge2",
    "staking",
    "c_staking",
    "funding_err_dur_guard",
    "max_order_distance_from_anchor",
    "scheduled_freeze_height",
    "cancel_aggressive_orders_at_open_interest_cap_guard",
    "last_hlp_cancel_time",
    "post_only_until_time",
    "post_only_until_height",
    "spot_twap_tracker",
    "user_to_display_name",
    "book_empty_user_states_pruning_guard",
    "user_to_scheduled_cancel",
    "hyperliquidity",
    "spot_disabled",
    "prune_agent_idx",
    "max_hlp_withdraw_fraction_per_day",
    "hlp_start_of_day_account_value",
    "pvs",
    "register_token_gas_auction",
    "perp_deploy_gas_auction",
    "spot_pair_deploy_gas_auction",
    "hyper_evm",
    "vtg",
    "begin_block_logic_guard",
    "user_to_evm_state",
    "multi_sig_tracker",
    "reserve_accumulators",
    "partial_liquidation_cooldown",
    "evm_enabled",
    "validator_l1_vote_tracker",
    "staking_link_tracker",
    "action_delayer",
    "default_hip3_limits",
    "hip3_stale_mark_px_guard",
    "disabled_precompiles",
    "lvt",
    "hip3_no_cross",
    "initial_usdc_evm_system_balance",
    "validator_l1_stream_tracker",
    "user_to_evm_to_l1_wei_remaining",
    "dex_abstraction_enabled",
    "hil",
    "oh",
    "pt",
    "pmi",
    "pmn",
    "lhvt",
    "advt",
    "msc",
];

/// Second names accepted by the Exchange matcher, with the field they select.
pub const EXCHANGE_ALIASES: [(&str, usize); 2] =
    [("default_perp_dex_limits", 42), ("hip3_isolated_only", 46)];

/// `Locus` field names in matcher order (0x3bd3ad0).
pub const LOCUS_FIELDS: [&str; 16] = [
    "ctx", "cls", "scl", "ftr", "ust", "chn", "pdl", "uaR", "blp", "qus", "ctr", "uac", "vlt",
    "hcm", "pmu", "msc",
];

/// How the #115 readers treat a field that is absent from its record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Absent {
    /// The map reader has a `missing field` site for it and the array reader
    /// an `invalid length` site.
    Rejected,
    /// No `missing field` site, but an `invalid length` site: accepted only
    /// when absent from a map (inferred: an `Option` read as `None`).
    MapOnly,
    /// Neither site: accepted in both layouts (inferred: `#[serde(default)]`).
    Defaulted,
}

use Absent::{Defaulted as D, MapOnly as O, Rejected as R};

/// Absent-field rule per Exchange field, the same in all five map readers
/// (0x1850600, 0x1d7f620, 0x2fd7260, 0x3efb050, 0x4827e70: 37 `missing
/// field` and 59 `duplicate field` sites each) and in the seven sequence
/// readers that call `invalid_length` 42 times (0x2fe66b0 among them).
pub const EXCHANGE_ABSENT: [Absent; 59] = [
    R, R, R, R, R, R, R, R, R, R, // 0..9
    R, R, R, O, R, R, R, R, R, R, // 10..19: 13 scheduled_freeze_height
    R, R, R, R, R, R, O, R, O, D, // 20..29: 26 hlp_start_of_day_*, 28, 29
    O, R, D, R, R, R, D, O, R, R, // 30..39: 30 auction, 32 vtg, 36, 37
    R, R, R, D, D, D, D, D, D, D, // 40..49
    D, D, D, D, D, D, R, D, R, // 50..58: 56 lhvt, 57 advt, 58 msc
];

/// Absent-field rule per Locus field, the same in its five map readers and six
/// sequence readers (0x332c430 is both: 14 `missing field` and 14
/// `invalid length` sites, none for `uaR` or `msc`).
pub const LOCUS_ABSENT: [Absent; 16] = [R, R, R, R, R, R, R, D, R, R, R, R, R, R, R, D];

/// Depth budget of the #115 MessagePack checkpoint decoder (`word_22`).
const DEPTH: u16 = 0x20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Layout {
    /// Named keys, as both #115 writers produce.
    Map,
    /// Values in field order.
    Array,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateFileError {
    /// A decoder error of the root visitor or the value reader. Owned
    /// diagnostics carry their text.
    Decoder {
        words: [u64; 4],
        message: Option<String>,
    },
    /// The root is not a map or an array.
    NotAState,
    /// serde `invalid_type`: a value of another type where `expected` is
    /// read. A record value that is not a map, an array or a bin reports
    /// its own struct; a nonempty bin reports its first byte as an integer
    /// against the type of the record's first field
    /// (`RE-012-i11358-state-file-exchange-forms`).
    InvalidType {
        expected: &'static str,
        unexpected: Unexpected,
    },
    Duplicate {
        record: &'static str,
        field: &'static str,
    },
    /// The first [`Absent::Rejected`] field, in field order, absent from a map.
    Missing {
        record: &'static str,
        field: &'static str,
    },
    /// An array record that ends before a field that is not
    /// [`Absent::Defaulted`]; `found` is that field's index.
    InvalidLength {
        record: &'static str,
        found: u32,
        expected: usize,
    },
    /// A key that is neither text, bytes nor an unsigned integer.
    KeyType { record: &'static str },
    /// Input whose #115 handling is not recovered.
    Unrecovered(&'static str),
}

impl StateFileError {
    // RE-012-i11358-pair23-B-state-array-excess. The #115 readers store
    // tag 4 and a u32 *consumed* count at +4. Clear unspecified bytes.
    fn excess_elements(consumed: u32) -> Self {
        Self::Decoder {
            words: [4 | (u64::from(consumed) << 32), 0, 0, 0],
            message: None,
        }
    }
}

impl std::fmt::Display for StateFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decoder {
                message: Some(text),
                ..
            } => f.write_str(text),
            Self::Decoder { words, .. } => write!(f, "decoder error {words:x?}"),
            Self::NotAState => f.write_str("invalid type, expected struct AbciStateDe"),
            Self::InvalidType {
                expected,
                unexpected,
            } => write!(f, "invalid type: {unexpected}, expected {expected}"),
            Self::Duplicate { field, .. } => write!(f, "duplicate field `{field}`"),
            Self::Missing { field, .. } => write!(f, "missing field `{field}`"),
            Self::InvalidLength {
                record,
                found,
                expected,
            } => {
                write!(
                    f,
                    "invalid length {found}, expected struct {record} with {expected} elements"
                )
            }
            Self::KeyType { record } => write!(f, "invalid key type in struct {record}"),
            Self::Unrecovered(what) => write!(f, "not recovered from #115: {what}"),
        }
    }
}

impl std::error::Error for StateFileError {}

/// The serde `Unexpected` values the #115 record readers 0x32caf70 (Exchange)
/// and 0x332c430 (Locus) report, as interpreted in
/// `RE-012-i11358-state-file-exchange-forms`. The display text follows serde's
/// `Unexpected` formatting (inferred; the formatter was not interpreted).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Unexpected {
    Bool(bool),
    Unsigned(u64),
    Signed(i64),
    /// IEEE-754 bits of the f64 the visitor receives (a float 32 widened).
    Float(u64),
    Str(String),
    Unit,
    /// Any extension value: only its marker and length are read.
    NewtypeStruct,
}

impl std::fmt::Display for Unexpected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Bool(b) => write!(f, "boolean `{b}`"),
            Self::Unsigned(n) => write!(f, "integer `{n}`"),
            Self::Signed(n) => write!(f, "integer `{n}`"),
            Self::Float(bits) => {
                let value = f64::from_bits(*bits);
                let text = value.to_string();
                let point = !value.is_finite() || text.contains(['.', 'e', 'E']);
                write!(
                    f,
                    "floating point `{text}{}`",
                    if point { "" } else { ".0" }
                )
            }
            Self::Str(text) => write!(f, "string {text:?}"),
            Self::Unit => f.write_str("unit value"),
            Self::NewtypeStruct => f.write_str("newtype struct"),
        }
    }
}

impl Unexpected {
    fn scalar(value: CheckpointScalar) -> Self {
        use CheckpointScalar as S;
        match value {
            S::Null => Self::Unit,
            S::Bool(b) => Self::Bool(b),
            S::U8(n) => Self::Unsigned(n.into()),
            S::U16(n) => Self::Unsigned(n.into()),
            S::U32(n) => Self::Unsigned(n.into()),
            S::U64(n) => Self::Unsigned(n),
            S::I8(n) => Self::Signed(n.into()),
            S::I16(n) => Self::Signed(n.into()),
            S::I32(n) => Self::Signed(n.into()),
            S::I64(n) => Self::Signed(n),
            // cvtss2sd at 0x3ba8225 widens the value (a NaN keeps its payload).
            S::F32Bits(bits) => Self::Float(f64::from(f32::from_bits(bits)).to_bits()),
            S::F64Bits(bits) => Self::Float(bits),
        }
    }
}

/// What a record reader expects: its own struct, and the type of its first
/// field (what a byte of a bin is read as, 0x3c2e7e0 for Exchange).
struct Expects {
    record: &'static str,
    first: &'static str,
}

const EXCHANGE_EXPECTS: Expects = Expects {
    record: "struct Exchange",
    first: "struct Locus",
};
const LOCUS_EXPECTS: Expects = Expects {
    record: "struct Locus",
    first: "struct Context",
};

/// One framed record: the encoded bytes of each field that is present.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record<'a, const N: usize> {
    pub layout: Layout,
    pub fields: [Option<&'a [u8]>; N],
    /// Keys the matcher sends to the ignored field, as their raw key bytes
    /// (text or binary body), or the encoded key when it is an integer.
    pub ignored: Vec<&'a [u8]>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateFile<'a> {
    pub exchange: Record<'a, 59>,
    pub locus: Record<'a, 16>,
    /// Bytes after the root value. Whether #115 rejects them is not recovered.
    pub trailing: usize,
}

/// Inputs read together by the #115 exchangeStatus comparison at 0x2b7c760.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExchangeStatusClocks {
    pub height: u64,
    pub time: ClockWords,
    pub post_only_until_time: ClockWords,
}

impl<'a> StateFile<'a> {
    /// Read both clocks from named or positional Exchange and Locus records.
    /// This projects selected values only. A successful projection says nothing
    /// about the validity of unrelated fields or the authenticity of the file.
    pub fn exchange_status_clocks(&self) -> Option<ExchangeStatusClocks> {
        use super::state_scalars::{Cursor, unsigned};
        use super::state_times::decode_time;

        // The Exchange array arm at 0x32cd2dd reads the same deadline as
        // map key 16. Both call the Locus reader for slot 0. Its positional
        // arm reads Context at 0x332c6ad and the chain at 0x332f373.
        // Reader::record already enforces the required fields and lengths.
        if self.trailing != 0 {
            return None;
        }
        // #115 Context reader 0x30d1c60, dispatch table 0x68ac4c.
        // Map completion guards at 0x30d2f54..0x30d317d require fields
        // 0, 2, 5, 6, 7 and 8. A sequence may end after next_lid, since
        // the four remaining slots have exhaustion defaults (0x30d3992..0x30d3c68).
        let mut reader = Reader::new(self.locus.fields[0]?);
        let ctx = reader
            .record(
                "Context",
                &Expects {
                    record: "struct Context",
                    first: "u64",
                },
                &[
                    "hardfork_height",
                    "hardfork",
                    "height",
                    "tx_index",
                    "round",
                    "time",
                    "prev_time",
                    "next_oid",
                    "next_lid",
                    "next_twap_id",
                    "system_nonce",
                    "use_system_nonce",
                    "mac",
                ],
                &[R, D, R, D, D, R, R, R, R, D, D, D, D],
                &[("initial_height", 0), ("consensus_round", 4)],
                |reader, _| reader.value(),
            )
            .ok()?;
        if !reader.span().is_empty() {
            return None;
        }
        // Scalar slot 0x64e2580 at 0x30d2be9. The returned height is at +0x28.
        let mut input = Cursor {
            bytes: ctx.fields[2]?,
            at: 0,
        };
        let (marker, token) = input.token().ok()?;
        let height = unsigned(marker, token).ok()?;
        if input.at != input.bytes.len() {
            return None;
        }
        // Context stub 0x3d4f3c0 and Exchange arms 0x2fd7f0b and 0x32cd2dd
        // reach the Time reader at 0x2f6fa30. Keep nanoseconds intact.
        let clock = |bytes: &[u8]| {
            let (t, used) = decode_time(bytes).ok()?;
            (used == bytes.len()).then_some(ClockWords {
                date_word: t.date.packed as u32,
                seconds: t.seconds_of_day,
                nanos: t.nanoseconds,
            })
        };
        Some(ExchangeStatusClocks {
            height,
            time: clock(ctx.fields[5]?)?,
            post_only_until_time: clock(self.exchange.fields[16]?)?,
        })
    }

    /// Absent field names. A file that reads has none that is
    /// [`Absent::Rejected`], or [`Absent::MapOnly`] in an array record.
    pub fn defaulted(&self) -> Vec<&'static str> {
        let exchange = self.exchange.fields.iter().zip(EXCHANGE_FIELDS);
        let locus = self.locus.fields.iter().zip(LOCUS_FIELDS);
        exchange
            .skip(1)
            .chain(locus)
            .filter(|(value, _)| value.is_none())
            .map(|(_, name)| name)
            .collect()
    }

    /// Locus `chn` written as the fixstr name of the chain, as the compact
    /// writer does at 0xb9a.
    pub fn chain(&self) -> Option<ChainName> {
        match self.locus.fields[5]? {
            [marker @ 0xa0..=0xbf, rest @ ..] if rest.len() == usize::from(marker & 31) => {
                ChainName::from_bytes(rest)
            }
            _ => None,
        }
    }
}

struct Reader<'a> {
    input: DecoderInput<'a>,
    messages: Vec<String>,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            input: DecoderInput::Rmp {
                span_00: bytes,
                span_10: bytes,
                byte_20: 1,
                word_22: DEPTH,
                byte_24: 0,
                argument: 0,
            },
            messages: Vec::new(),
        }
    }

    fn error(&mut self, error: DecoderError) -> StateFileError {
        match error {
            DecoderError::Rmp(words) => {
                let message = (words[0] == 6)
                    .then(|| self.messages.get(words[2] as usize).cloned())
                    .flatten();
                StateFileError::Decoder { words, message }
            }
            DecoderError::Other(word) => StateFileError::Decoder {
                words: [word, 0, 0, 0],
                message: None,
            },
        }
    }

    fn span(&self) -> &'a [u8] {
        match self.input {
            DecoderInput::Rmp { span_10, .. } => span_10,
            DecoderInput::Other { .. } => unreachable!(),
        }
    }

    fn value(&mut self) -> Result<&'a [u8], StateFileError> {
        self.input.take_ignored().map_err(|e| self.error(e))
    }

    /// Read a key the way the field matchers see it: text and binary keys
    /// by name, unsigned integers by index (inferred from serde derive).
    fn key(&mut self, record: &'static str) -> Result<Key<'a>, StateFileError> {
        let at = self.span();
        if !matches!(
            at.first(),
            Some(0x00..=0x7f | 0xa0..=0xbf | 0xc4..=0xc6 | 0xcc..=0xcf | 0xd9..=0xdb)
        ) {
            return Err(StateFileError::KeyType { record });
        }
        use CheckpointScalar::{U8, U16, U32, U64};
        Ok(match self.input.read_prefix().map_err(|e| self.error(e))? {
            CheckpointPrefix::Str(name) | CheckpointPrefix::Binary(name) => Key::Name(name),
            CheckpointPrefix::Scalar(U8(n)) => {
                Key::Index(u64::from(n), &at[..at.len() - self.span().len()])
            }
            CheckpointPrefix::Scalar(U16(n)) => {
                Key::Index(u64::from(n), &at[..at.len() - self.span().len()])
            }
            CheckpointPrefix::Scalar(U32(n)) => {
                Key::Index(u64::from(n), &at[..at.len() - self.span().len()])
            }
            CheckpointPrefix::Scalar(U64(n)) => Key::Index(n, &at[..at.len() - self.span().len()]),
            _ => unreachable!(),
        })
    }

    /// Read one record. `field` reads the value of a matched field.
    fn record<const N: usize>(
        &mut self,
        record: &'static str,
        expects: &Expects,
        names: &[&'static str; N],
        absent: &[Absent; N],
        aliases: &[(&str, usize)],
        mut field: impl FnMut(&mut Self, usize) -> Result<&'a [u8], StateFileError>,
    ) -> Result<Record<'a, N>, StateFileError> {
        let (layout, count) = match self.input.read_prefix().map_err(|e| self.error(e))? {
            CheckpointPrefix::Map(n) => (Layout::Map, n),
            CheckpointPrefix::Array(n) => (Layout::Array, n),
            prefix => return Err(self.not_a_record(record, N, expects, prefix)),
        };
        self.input.enter().map_err(|e| self.error(e))?;
        let mut out = Record {
            layout,
            fields: [None; N],
            ignored: Vec::new(),
        };
        match layout {
            Layout::Array => {
                // Elements are read in field order; past the end, a field
                // without a default is `invalid length` with its own index.
                for index in 0..N {
                    if index < count as usize {
                        out.fields[index] = Some(field(self, index)?);
                    } else if absent[index] != Absent::Defaulted {
                        return Err(StateFileError::InvalidLength {
                            record,
                            found: index as u32,
                            expected: N,
                        });
                    }
                }
                // Exchange 0x32ccb1c and Locus 0x333168f check the remainder
                // after the last field succeeds, without reading another marker.
                if count as usize > N {
                    return Err(StateFileError::excess_elements(N as u32));
                }
            }
            Layout::Map => {
                for _ in 0..count {
                    let (index, raw) = match self.key(record)? {
                        Key::Name(name) => {
                            let found =
                                names.iter().position(|n| n.as_bytes() == name).or_else(|| {
                                    aliases
                                        .iter()
                                        .find(|(alias, _)| alias.as_bytes() == name)
                                        .map(|&(_, i)| i)
                                });
                            (found, name)
                        }
                        Key::Index(n, raw) => ((n < N as u64).then_some(n as usize), raw),
                    };
                    let Some(index) = index else {
                        out.ignored.push(raw);
                        self.value()?;
                        continue;
                    };
                    if out.fields[index].is_some() {
                        return Err(StateFileError::Duplicate {
                            record,
                            field: names[index],
                        });
                    }
                    out.fields[index] = Some(field(self, index)?);
                }
                // The first rejected absent field in field order is reported.
                if let Some(index) =
                    (0..N).find(|&i| out.fields[i].is_none() && absent[i] == Absent::Rejected)
                {
                    return Err(StateFileError::Missing {
                        record,
                        field: names[index],
                    });
                }
            }
        }
        self.input.leave();
        Ok(out)
    }
}

impl<'a> Reader<'a> {
    /// A record value that is neither a map nor an array. #115 reads a bin
    /// (0x32cb73a) as a sequence of its bytes (0x2fe66b0), so an empty one is
    /// `invalid length 0` and any other fails on its first byte; every other
    /// marker is `invalid type` against the record's own struct.
    fn not_a_record(
        &mut self,
        record: &'static str,
        fields: usize,
        expects: &Expects,
        prefix: CheckpointPrefix<'a>,
    ) -> StateFileError {
        let invalid = |expected, unexpected| StateFileError::InvalidType {
            expected,
            unexpected,
        };
        match prefix {
            CheckpointPrefix::Binary([]) => StateFileError::InvalidLength {
                record,
                found: 0,
                expected: fields,
            },
            CheckpointPrefix::Binary([byte, ..]) => {
                invalid(expects.first, Unexpected::Unsigned((*byte).into()))
            }
            CheckpointPrefix::Str(bytes) => match std::str::from_utf8(bytes) {
                Ok(text) => invalid(expects.record, Unexpected::Str(text.to_owned())),
                // Invalid UTF-8 is rmp_serde's tag 7 (valid_up_to, error_len),
                // as at the root (`CheckpointPrefix::string_rejection`).
                Err(error) => StateFileError::Decoder {
                    words: [
                        7,
                        error.valid_up_to() as u64,
                        error.error_len().map_or(0, |n| 1 | ((n as u64) << 8)),
                        0,
                    ],
                    message: None,
                },
            },
            CheckpointPrefix::Scalar(value) => invalid(expects.record, Unexpected::scalar(value)),
            CheckpointPrefix::Map(_) | CheckpointPrefix::Array(_) => unreachable!(),
            CheckpointPrefix::Deferred => self.extension(expects),
        }
    }

    /// The prefix reader defers extension markers. #115 reads the marker and
    /// the length of an ext 8/16/32 (not the type byte or the data) and then
    /// rejects it as a newtype struct; a cut length is an end-of-input error
    /// whose first word also carries the marker.
    fn extension(&mut self, expects: &Expects) -> StateFileError {
        let at = self.span();
        let width = match at.first() {
            Some(0xd4..=0xd8) => 0,
            Some(0xc7) => 1,
            Some(0xc8) => 2,
            Some(0xc9) => 4,
            _ => return StateFileError::Unrecovered("deferred marker"),
        };
        if at.len() <= width {
            let marker = u64::from(at[0]);
            return StateFileError::Decoder {
                words: [1 | marker << 8 | (marker - 0xc0) << 16, 0x64622f0, 0, 0],
                message: None,
            };
        }
        StateFileError::InvalidType {
            expected: expects.record,
            unexpected: Unexpected::NewtypeStruct,
        }
    }
}

enum Key<'a> {
    Name(&'a [u8]),
    Index(u64, &'a [u8]),
}

/// Split a #115 `abci_state` MessagePack image into its Exchange and Locus fields.
pub fn read_state_file(bytes: &[u8]) -> Result<StateFile<'_>, StateFileError> {
    let mut reader = Reader::new(bytes);
    let mut messages = Vec::new();
    let dispatch = reader.input.seek_exchange(|text| {
        messages.push(text);
        messages.len() as u64 - 1
    });
    reader.messages = messages;
    let (map_pairs, excess_root) = match dispatch.map_err(|e| reader.error(e))? {
        RootDispatch::MapExchange { remaining } => (remaining, false),
        RootDispatch::ArrayExchange { remaining } => (0, remaining != 0),
        RootDispatch::DeferredKey { .. } => {
            return Err(StateFileError::Unrecovered("root key form"));
        }
        RootDispatch::Other(_) => return Err(StateFileError::NotAState),
    };
    let mut locus = None;
    let exchange = reader.record(
        "Exchange",
        &EXCHANGE_EXPECTS,
        &EXCHANGE_FIELDS,
        &EXCHANGE_ABSENT,
        &EXCHANGE_ALIASES,
        |reader, index| {
            if index != 0 {
                return reader.value();
            }
            let start = reader.span();
            let read = reader.record(
                "Locus",
                &LOCUS_EXPECTS,
                &LOCUS_FIELDS,
                &LOCUS_ABSENT,
                &[],
                |reader, _| reader.value(),
            )?;
            locus = Some(read);
            Ok(&start[..start.len() - reader.span().len()])
        },
    )?;
    // 0x32670e4 checks the root array length only after reading Exchange.
    if excess_root {
        return Err(StateFileError::excess_elements(1));
    }
    for _ in 0..map_pairs {
        match reader.input.read_root_key().map_err(|e| reader.error(e))? {
            RootKey::Exchange => {
                return Err(StateFileError::Duplicate {
                    record: "AbciStateDe",
                    field: "exchange",
                });
            }
            RootKey::Unknown => {
                reader.value()?;
            }
            RootKey::Deferred => return Err(StateFileError::Unrecovered("root key form")),
        }
    }
    // `locus` is rejected when absent, so a record that read has one.
    let locus = locus.ok_or(StateFileError::Missing {
        record: "Exchange",
        field: "locus",
    })?;
    Ok(StateFile {
        exchange,
        locus,
        trailing: reader.span().len(),
    })
}
