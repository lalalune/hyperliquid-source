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
//! The child codecs, which fields have defaults, and how integer keys are
//! matched are not recovered from #115; see the packet for what is inferred.

use super::restore::{
    CheckpointPrefix, CheckpointScalar, DecoderError, DecoderInput, RootDispatch, RootKey,
};
use node115_chain_name_codec::ChainName;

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
    /// The value of a record is not a map or an array.
    NotARecord { record: &'static str },
    Duplicate {
        record: &'static str,
        field: &'static str,
    },
    /// An array record shorter than its field count.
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

impl std::fmt::Display for StateFileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Decoder {
                message: Some(text),
                ..
            } => f.write_str(text),
            Self::Decoder { words, .. } => write!(f, "decoder error {words:x?}"),
            Self::NotAState => f.write_str("invalid type, expected struct AbciStateDe"),
            Self::NotARecord { record } => write!(f, "invalid type, expected struct {record}"),
            Self::Duplicate { field, .. } => write!(f, "duplicate field `{field}`"),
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

impl<'a> StateFile<'a> {
    /// Field names absent from a map record. Which of them #115 would
    /// default instead of rejecting is not recovered.
    pub fn missing(&self) -> Vec<&'static str> {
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
        names: &[&'static str; N],
        aliases: &[(&str, usize)],
        mut field: impl FnMut(&mut Self, usize) -> Result<&'a [u8], StateFileError>,
    ) -> Result<Record<'a, N>, StateFileError> {
        let (layout, count) = match self.input.read_prefix().map_err(|e| self.error(e))? {
            CheckpointPrefix::Map(n) => (Layout::Map, n),
            CheckpointPrefix::Array(n) => (Layout::Array, n),
            _ => return Err(StateFileError::NotARecord { record }),
        };
        self.input.enter().map_err(|e| self.error(e))?;
        let mut out = Record {
            layout,
            fields: [None; N],
            ignored: Vec::new(),
        };
        match layout {
            Layout::Array => {
                if (count as usize) < N {
                    return Err(StateFileError::InvalidLength {
                        record,
                        found: count,
                        expected: N,
                    });
                }
                if count as usize > N {
                    return Err(StateFileError::Unrecovered(
                        "array record longer than its field count",
                    ));
                }
                for index in 0..N {
                    out.fields[index] = Some(field(self, index)?);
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
            }
        }
        self.input.leave();
        Ok(out)
    }
}

enum Key<'a> {
    Name(&'a [u8]),
    Index(u64, &'a [u8]),
}

/// Split a #115 `abci_state` MessagePack image into its Exchange and Locus fields.
pub fn read_state_file(bytes: &[u8]) -> Result<StateFile<'_>, StateFileError> {
    let mut reader = Reader {
        input: DecoderInput::Rmp {
            span_00: bytes,
            span_10: bytes,
            byte_20: 1,
            word_22: DEPTH,
            byte_24: 0,
            argument: 0,
        },
        messages: Vec::new(),
    };
    let mut messages = Vec::new();
    let dispatch = reader.input.seek_exchange(|text| {
        messages.push(text);
        messages.len() as u64 - 1
    });
    reader.messages = messages;
    let remaining = match dispatch.map_err(|e| reader.error(e))? {
        RootDispatch::MapExchange { remaining } => Some(remaining),
        RootDispatch::ArrayExchange { remaining: 0 } => None,
        RootDispatch::ArrayExchange { .. } => {
            return Err(StateFileError::Unrecovered(
                "root array longer than one element",
            ));
        }
        RootDispatch::DeferredKey { .. } => {
            return Err(StateFileError::Unrecovered("root key form"));
        }
        RootDispatch::Other(_) => return Err(StateFileError::NotAState),
    };
    let mut locus = None;
    let exchange = reader.record(
        "Exchange",
        &EXCHANGE_FIELDS,
        &EXCHANGE_ALIASES,
        |reader, index| {
            if index != 0 {
                return reader.value();
            }
            let start = reader.span();
            locus = Some(reader.record("Locus", &LOCUS_FIELDS, &[], |reader, _| reader.value())?);
            Ok(&start[..start.len() - reader.span().len()])
        },
    )?;
    for _ in 0..remaining.unwrap_or(0) {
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
    let Some(locus) = locus else {
        // Map layout without a `locus` key.
        return Ok(StateFile {
            exchange,
            locus: Record {
                layout: Layout::Map,
                fields: [None; 16],
                ignored: Vec::new(),
            },
            trailing: reader.span().len(),
        });
    };
    Ok(StateFile {
        exchange,
        locus,
        trailing: reader.span().len(),
    })
}
