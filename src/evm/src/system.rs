//! Node #115 HyperEVM dual-block gas limits, embedded system contracts, and
//! `CoreWriter` (`0x3333...3333`) v1 `RawAction(address,bytes)` frame parser.
//!
//! Grounded statically in node #115 (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`):
//! - Dual-block gas limits (`0x433dd2b..0x433dd3d` & `0x2a1e377..0x2a1e38f`):
//!   `SMALL_BLOCK_GAS_LIMIT = 3_000_000` (`0x2dc6c0`), `BIG_BLOCK_GAS_LIMIT = 30_000_000` (`0x1c9c380`).
//! - Dual-block builder cadence/bucket-guard constants (`0x2c71ff8` & `0x2c72512`):
//!   `build_small_evm_block_and_apply_l1_effects` `(0.03, 0.07)` (`0x4554f0`),
//!   `build_big_evm_block_and_apply_l1_effects` `(0.05, 0.05)` (`0x453520`).
//! - 3 system contracts installed in `0x434bda0..0x434be01` (`0x64fd8f8`/`0x64fd918`/`0x64fd938`):
//!   `CoreWriter` (`0x33*20`, 544 B), `HypeSystem` (`0x22*20`, 122 B), `WHype` (`0x55*20`, 2,041 B).
//! - `CoreWriter` v1 `RawAction(address,bytes)` parser (`0x38bf120..0x38c044c`, JT `0x79e340`):
//!   length `4..=1000`, `version == 1`, big-endian 24-bit `action_id` in `1..=17` with `14` rejected.
//! - Read precompile input decoder families across all 21 addresses `0x0800..=0x0814`.

/// Small-block gas limit observed in `0x433dd35` and `0x2a1e380` (`0x2dc6c0`).
pub const SMALL_BLOCK_GAS_LIMIT: u64 = 3_000_000;

/// Big-block gas limit observed in `0x433dd30` and `0x2a1e37b` (`0x1c9c380`).
pub const BIG_BLOCK_GAS_LIMIT: u64 = 30_000_000;

/// Small-block builder label (`0x60ea04`, 42 bytes) and bucket-guard `f64` pair (`0x4554f0`).
pub const BUILD_SMALL_BLOCK_LABEL: &str = "build_small_evm_block_and_apply_l1_effects";
pub const SMALL_BLOCK_GUARD_PAIR: (f64, f64) = (0.03, 0.07);

/// Big-block builder label (`0x60ea2e`, 40 bytes) and bucket-guard `f64` pair (`0x453520`).
pub const BUILD_BIG_BLOCK_LABEL: &str = "build_big_evm_block_and_apply_l1_effects";
pub const BIG_BLOCK_GUARD_PAIR: (f64, f64) = (0.05, 0.05);

/// Dual-block execution lane selected by `using_big_blocks` (`byte [rax + 0x1c]` / `byte [rsp + 0x44]`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum EvmBlockKind {
    Small,
    Big,
}

impl EvmBlockKind {
    /// Select lane from the boolean flag (`0 => Small`, `nonzero => Big`).
    #[must_use]
    pub const fn from_using_big_blocks(using_big_blocks: bool) -> Self {
        if using_big_blocks {
            Self::Big
        } else {
            Self::Small
        }
    }

    /// Exact gas limit selected by `cmovne` in `0x433dd3a` and `0x2a1e385`.
    #[must_use]
    pub const fn gas_limit(self) -> u64 {
        match self {
            Self::Small => SMALL_BLOCK_GAS_LIMIT,
            Self::Big => BIG_BLOCK_GAS_LIMIT,
        }
    }

    /// Exact bucket-guard `(f64, f64)` pair from `0x4554f0` / `0x453520`.
    #[must_use]
    pub const fn guard_pair(self) -> (f64, f64) {
        match self {
            Self::Small => SMALL_BLOCK_GUARD_PAIR,
            Self::Big => BIG_BLOCK_GUARD_PAIR,
        }
    }

    /// Exact `.rodata` builder label (`0x60ea04` / `0x60ea2e`).
    #[must_use]
    pub const fn builder_label(self) -> &'static str {
        match self {
            Self::Small => BUILD_SMALL_BLOCK_LABEL,
            Self::Big => BUILD_BIG_BLOCK_LABEL,
        }
    }
}

/// CoreWriter system contract address (`0x3333...3333`, `.rodata` `0x7cab27`).
pub const CORE_WRITER_ADDRESS: [u8; 20] = [0x33; 20];

/// Native HYPE deposit system contract address (`0x2222...2222`, `.rodata` `0x7caac9`).
pub const HYPE_SYSTEM_ADDRESS: [u8; 20] = [0x22; 20];

/// WHYPE wrapper system contract address (`0x5555...5555`, `.rodata` `0x7cab3b`).
pub const WHYPE_SYSTEM_ADDRESS: [u8; 20] = [0x55; 20];

/// Solidity event signature parsed by `0x38bf120` (`.rodata` `0x7a0b19`).
pub const CORE_WRITER_RAW_ACTION_EVENT: &str = "RawAction(address,bytes)";

/// Solidity event signature parsed by `0x3897560` (`.rodata` `0x7a0bab`).
pub const HYPE_RECEIVED_EVENT: &str = "Received(address,uint256)";

/// Metadata for each embedded HyperEVM system contract installed in `0x434bda0..0x434be01`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SystemContractSpec {
    pub name: &'static str,
    pub address: [u8; 20],
    pub bytecode_len: usize,
    pub bytecode_sha256_hex: &'static str,
}

/// All 3 HyperEVM system contracts installed in `0x434bda0` (`0x64fd8f8`/`0x64fd918`/`0x64fd938`).
pub const HYPER_EVM_SYSTEM_CONTRACTS: [SystemContractSpec; 3] = [
    SystemContractSpec {
        name: "CoreWriter",
        address: CORE_WRITER_ADDRESS,
        bytecode_len: 544,
        bytecode_sha256_hex: "fd053fae53aa5ff797c8de9d38f5180d3c280228ae2d669ef9a83ab7834dac83",
    },
    SystemContractSpec {
        name: "HypeSystem",
        address: HYPE_SYSTEM_ADDRESS,
        bytecode_len: 122,
        bytecode_sha256_hex: "89c9f51d82a9ec4b4f386d157c477ac7e396bff125e461f691be57bc5d2f816a",
    },
    SystemContractSpec {
        name: "WHype",
        address: WHYPE_SYSTEM_ADDRESS,
        bytecode_len: 2041,
        bytecode_sha256_hex: "f7d3c155f5cbc8c04736f97f628e0547f2c7cd6d7bc38acfaf74d7e975f81d6b",
    },
];

/// Exact CoreWriter `RawAction` byte-length limits observed at `0x38bf48c..0x38bf4af`.
pub const CORE_WRITER_MIN_RAW_LEN: usize = 4;
pub const CORE_WRITER_MAX_RAW_LEN: usize = 1000;

/// Only accepted CoreWriter wire version byte (`0x38bf508: cmp r13b, 1`).
pub const CORE_WRITER_VERSION_V1: u8 = 1;

/// Highest action ID in jump table `0x79e340` (`0x38bf512: dec rbx; cmp rbx, 0x10`).
pub const CORE_WRITER_MAX_ACTION_ID: u32 = 17;

/// All 16 active `CoreWriter` v1 action IDs in node #115 (`14` jumps directly to reject `0x38c0323`).
pub const CORE_WRITER_ACTIVE_ACTION_IDS: [u32; 16] =
    [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 15, 16, 17];

/// Parsed 4-byte `CoreWriter` v1 frame header plus borrowed ABI payload bytes (`raw_data[4..]`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreWriterFrame<'a> {
    pub version: u8,
    pub action_id: u32,
    pub payload: &'a [u8],
}

/// Errors produced by `parse_core_writer_frame` matching `0x38bf48a..0x38bf531`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreWriterFrameError {
    /// Length outside `1..=1000` (`0x38bf48c..0x38bf4a1` -> `0x38c0332`).
    LengthOutOfRange(usize),
    /// Length in `1..=3`, shorter than the 4-byte header (`0x38bf4a7..0x38bf4af` -> `0x38bf65d`).
    HeaderTooShort(usize),
    /// Disabled by `disabled_core_writer_actions` (`0x38bf4e5..0x38bf502` -> `0x38c0323`).
    ActionDisabled { version: u8, action_id: u32 },
    /// Version byte != 1 (`0x38bf508..0x38bf50c` -> `0x38c0323`).
    UnsupportedVersion(u8),
    /// Action ID is 0, 14 (explicit reject slot), or > 17 (`0x38bf512..0x38bf531` -> `0x38c0323`).
    UnsupportedActionId(u32),
}

/// Returns true iff `action_id` is one of the 16 active jump-table slots in `0x79e340`.
#[must_use]
pub const fn is_core_writer_action_id_active(action_id: u32) -> bool {
    (action_id >= 1 && action_id <= 13) || (action_id >= 15 && action_id <= 17)
}

/// Parse and validate a `CoreWriter` `RawAction(address,bytes)` payload following the exact
/// check order observed in `0x38bf48a..0x38bf531`:
/// 1. `1 <= raw.len() <= 1000`
/// 2. `raw.len() >= 4`
/// 3. Decode `version = raw[0]` and big-endian 24-bit `action_id = raw[1..4]`
/// 4. Optional `is_disabled(version, action_id)` gate (`0x35be2f0`)
/// 5. `version == 1`
/// 6. `action_id` in active jump-table slots (`1..=13`, `15..=17`; `14` rejected).
pub fn parse_core_writer_frame<F>(
    raw: &[u8],
    is_disabled: F,
) -> Result<CoreWriterFrame<'_>, CoreWriterFrameError>
where
    F: Fn(u8, u32) -> bool,
{
    if raw.is_empty() || raw.len() > CORE_WRITER_MAX_RAW_LEN {
        return Err(CoreWriterFrameError::LengthOutOfRange(raw.len()));
    }
    if raw.len() < CORE_WRITER_MIN_RAW_LEN {
        return Err(CoreWriterFrameError::HeaderTooShort(raw.len()));
    }
    let version = raw[0];
    let action_id = u32::from_be_bytes([0, raw[1], raw[2], raw[3]]);
    if is_disabled(version, action_id) {
        return Err(CoreWriterFrameError::ActionDisabled { version, action_id });
    }
    if version != CORE_WRITER_VERSION_V1 {
        return Err(CoreWriterFrameError::UnsupportedVersion(version));
    }
    if !is_core_writer_action_id_active(action_id) {
        return Err(CoreWriterFrameError::UnsupportedActionId(action_id));
    }
    Ok(CoreWriterFrame {
        version,
        action_id,
        payload: &raw[4..],
    })
}

/// One static word of a `CoreWriter` action payload.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AbiWord {
    Address,
    Bool,
    /// Unsigned integer of this many bytes.
    Uint(usize),
}

impl AbiWord {
    /// Leading bytes that must be zero. The last byte of a `bool` is free: any
    /// nonzero value decodes as true.
    const fn padding(self) -> usize {
        match self {
            Self::Address => 12,
            Self::Bool => 31,
            Self::Uint(bytes) => 32 - bytes,
        }
    }
}

/// Argument tuple of a `CoreWriter` action, read from the type name in the
/// failure helper that its decoder calls. Evidence:
/// `research/work-items/RE-011-node115-evm-identity-batch-4`.
///
/// `None` for inactive actions and for action 9, whose `(address,string)` is dynamic.
#[must_use]
pub const fn core_writer_action_words(action_id: u32) -> Option<&'static [AbiWord]> {
    use AbiWord::{Address, Bool, Uint};
    Some(match action_id {
        1 => &[Uint(4), Bool, Uint(8), Uint(8), Bool, Uint(1), Uint(16)],
        2 => &[Address, Bool, Uint(8)],
        3 => &[Address, Uint(8), Bool],
        4 | 5 => &[Uint(8)],
        6 => &[Address, Uint(8), Uint(8)],
        7 => &[Uint(8), Bool],
        8 => &[Uint(8), Uint(1), Uint(8)],
        10 => &[Uint(4), Uint(8)],
        11 => &[Uint(4), Uint(16)],
        12 => &[Uint(8), Address],
        13 => &[Address, Address, Uint(4), Uint(4), Uint(8), Uint(8)],
        15 => &[Uint(1), Uint(8), Uint(8)],
        16 => &[Address, Uint(1)],
        17 => &[Uint(1), Uint(4), Uint(4), Uint(8)],
        _ => return None,
    })
}

/// Split a static `CoreWriter` payload into its words, rejecting a short payload
/// before nonzero padding. Bytes after the tuple are ignored.
///
/// `None` when [`core_writer_action_words`] has no static tuple for the action.
pub fn split_core_writer_payload(
    action_id: u32,
    payload: &[u8],
) -> Option<Result<Vec<&[u8]>, IntegerReadError>> {
    let words = core_writer_action_words(action_id)?;
    let Some(tuple) = payload.get(..32 * words.len()) else {
        return Some(Err(IntegerReadError::Truncated));
    };
    Some(
        words
            .iter()
            .zip(tuple.chunks_exact(32))
            .map(|(kind, word)| {
                let (padding, value) = word.split_at(kind.padding());
                if padding.iter().any(|&b| b != 0) {
                    return Err(IntegerReadError::NonCanonical);
                }
                Ok(value)
            })
            .collect(),
    )
}

/// Exclusive bound the parser puts on the scaled `u64` words of actions 1 and 10:
/// `movabs rax, 0x0ccccccccccccccc; cmp; jae` at `0x38bf557..0x38bf57d` (action 1
/// words 2 and 3) and `0x38bfd49..0x38bfd56` (action 10 word 1). Evidence:
/// `research/work-items/RE-011-i3918-corewriter-parser-emulation`.
pub const CORE_WRITER_SCALED_U64_BOUND: u64 = 0x0ccc_cccc_cccc_cccc;

/// Value checks the parser `0x38bf120` applies after an action decoder succeeds,
/// established by interpreting the target code (`RE-011-i3918-corewriter-parser-emulation`).
/// `words` are the value slices returned by [`split_core_writer_payload`].
///
/// - action 1: words 2 and 3 below [`CORE_WRITER_SCALED_U64_BOUND`], word 5 in `1..=3`;
/// - action 8: word 1 in `1..=3`; action 16: word 1 in `1..=3`; action 15: word 0 at most 3;
/// - action 10: word 1 below [`CORE_WRITER_SCALED_U64_BOUND`];
/// - action 17 `(kind, first, second, amount)`: kind 0 needs `first == 0` and `amount != 0`,
///   kind 1 needs `first == 0`, kind 2 needs `second == 0`, kind 3 needs `amount != 0`,
///   other kinds are refused.
///
/// Every other active action (and action 9, decoded separately) has no value check.
#[must_use]
pub fn core_writer_action_values_admitted(action_id: u32, words: &[&[u8]]) -> bool {
    fn value(words: &[&[u8]], index: usize) -> u128 {
        words.get(index).map_or(0, |w| {
            w.iter().fold(0u128, |acc, &b| acc << 8 | u128::from(b))
        })
    }
    let scaled = |index| value(words, index) < u128::from(CORE_WRITER_SCALED_U64_BOUND);
    let small_enum = |index| (1..=3).contains(&value(words, index));
    match action_id {
        1 => scaled(2) && scaled(3) && small_enum(5),
        8 | 16 => small_enum(1),
        10 => scaled(1),
        15 => value(words, 0) <= 3,
        17 => {
            let (first, second, amount) = (value(words, 1), value(words, 2), value(words, 3));
            match value(words, 0) {
                0 => first == 0 && amount != 0,
                1 => first == 0,
                2 => second == 0,
                3 => amount != 0,
                _ => false,
            }
        }
        _ => true,
    }
}

/// Encode a `CoreWriter` v1 frame (`[version, action_id_be24, payload...]`).
#[must_use]
pub fn encode_core_writer_frame(version: u8, action_id: u32, payload: &[u8]) -> Option<Vec<u8>> {
    if action_id > 0x00ff_ffff {
        return None;
    }
    let total = CORE_WRITER_MIN_RAW_LEN.checked_add(payload.len())?;
    if total > CORE_WRITER_MAX_RAW_LEN {
        return None;
    }
    let be = action_id.to_be_bytes();
    let mut out = Vec::with_capacity(total);
    out.push(version);
    out.extend_from_slice(&be[1..4]);
    out.extend_from_slice(payload);
    Some(out)
}

/// Successfully decoded CoreWriter action 9 `(address,string)` arguments.
///
/// The field names are descriptive; the target establishes only the ABI types.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreWriterAction9<'a> {
    pub address: [u8; 20],
    pub string: &'a str,
}

/// Rejection cases for the action-9 head check at `0x38bee80` and decoder at `0x38d3490`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreWriterAction9Error {
    Truncated,
    NonCanonicalAddress,
    InvalidTailOffset,
    StringTooLong,
    InvalidUtf8,
}

/// Decode the action-9 `(address,string)` payload using node #115's admission rules.
///
/// `0x38bee80` first requires 96 bytes, zero address padding, a tail offset of
/// 64, and a string length no greater than 255. The generic Alloy decoder then
/// checks the exact string slice and UTF-8. Like Alloy's `peek_len`, this does
/// not require a full padding word or zero trailing bytes.
pub fn decode_core_writer_action9(
    payload: &[u8],
) -> Result<CoreWriterAction9<'_>, CoreWriterAction9Error> {
    use CoreWriterAction9Error as Error;

    if payload.len() < 96 {
        return Err(Error::Truncated);
    }
    if payload[..12].iter().any(|&byte| byte != 0) {
        return Err(Error::NonCanonicalAddress);
    }
    if payload[32..63].iter().any(|&byte| byte != 0) || payload[63] != 64 {
        return Err(Error::InvalidTailOffset);
    }
    if payload[64..95].iter().any(|&byte| byte != 0) {
        return Err(Error::StringTooLong);
    }
    let length = usize::from(payload[95]);
    let string = payload.get(96..96 + length).ok_or(Error::Truncated)?;
    let string = core::str::from_utf8(string).map_err(|_| Error::InvalidUtf8)?;
    let mut address = [0; 20];
    address.copy_from_slice(&payload[12..32]);
    Ok(CoreWriterAction9 { address, string })
}

/// Input ABI decoder family statically observed in the prologue of each of the 21
/// HyperEVM read precompiles (`0x0800..=0x0814`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadPrecompileInputDecoder {
    /// No input decoder call (`0x0809` L1BlockNumber).
    Empty,
    /// `0x3896ec0` (348 B): 1-word (`>= 32` B) uint/index decoder.
    SingleWordUint,
    /// `0x3897020` (469 B): 2-word (`>= 64` B) `(address, uint)` decoder.
    AddressAndUint,
    /// `0x3897200` (318 B): 1-word (`>= 32` B) decoder (`0x0812`).
    SingleWord3897200,
    /// Inline position inputs at 0x38e1060 and 0x38e41f0.
    AddressAndUint16,
    AddressAndUint32,
    /// Other inline decoders. 0x38f9750 drops the ABI error.
    GenericEthAbi,
}

/// Look up the observed input ABI decoder family for any of the 21 node #115 read precompiles.
#[must_use]
pub const fn read_precompile_input_decoder(suffix: u16) -> Option<ReadPrecompileInputDecoder> {
    match suffix {
        0x0809 => Some(ReadPrecompileInputDecoder::Empty),
        0x0806 | 0x0807 | 0x0808 | 0x080a | 0x080b | 0x080c | 0x080d | 0x080e | 0x0814 => {
            Some(ReadPrecompileInputDecoder::SingleWordUint)
        }
        0x0801 | 0x0811 => Some(ReadPrecompileInputDecoder::AddressAndUint),
        0x0812 => Some(ReadPrecompileInputDecoder::SingleWord3897200),
        0x0800 => Some(ReadPrecompileInputDecoder::AddressAndUint16),
        0x0813 => Some(ReadPrecompileInputDecoder::AddressAndUint32),
        0x0802 | 0x0803 | 0x0804 | 0x0805 | 0x080f | 0x0810 => {
            Some(ReadPrecompileInputDecoder::GenericEthAbi)
        }
        _ => None,
    }
}

/// Successful payloads of the integer decoders, widening address tuple values to u64.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegerReadInput {
    Index(u32),
    AddressAndValue([u8; 20], u64),
    Value(u64),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IntegerReadError {
    Truncated,
    NonCanonical,
}

/// None leaves non-integer callbacks to their own decoders. Check the entire
/// tuple's length before validating padding. Gas admission is caller-owned,
/// and trailing bytes count toward gas but are ignored by these decoders.
pub fn decode_integer_read(
    suffix: u16,
    input: &[u8],
) -> Option<Result<IntegerReadInput, IntegerReadError>> {
    use IntegerReadInput::*;
    use ReadPrecompileInputDecoder::*;

    fn word<const N: usize>(bytes: &[u8]) -> Result<[u8; N], IntegerReadError> {
        let (padding, value) = bytes.split_at(32 - N);
        if padding.iter().any(|&b| b != 0) {
            return Err(IntegerReadError::NonCanonical);
        }
        Ok(value.try_into().expect("one complete ABI word"))
    }

    let decoder = read_precompile_input_decoder(suffix)?;
    let size = match decoder {
        SingleWordUint | SingleWord3897200 => 32,
        AddressAndUint | AddressAndUint16 | AddressAndUint32 => 64,
        _ => return None,
    };
    let Some(tuple) = input.get(..size) else {
        return Some(Err(IntegerReadError::Truncated));
    };
    Some(match decoder {
        SingleWordUint => word(tuple).map(u32::from_be_bytes).map(Index),
        SingleWord3897200 => word(tuple).map(u64::from_be_bytes).map(Value),
        AddressAndUint | AddressAndUint16 | AddressAndUint32 => {
            word(&tuple[..32]).and_then(|address| {
                let index = &tuple[32..];
                let value = match decoder {
                    AddressAndUint16 => u64::from(u16::from_be_bytes(word(index)?)),
                    AddressAndUint32 => u64::from(u32::from_be_bytes(word(index)?)),
                    _ => u64::from_be_bytes(word(index)?),
                };
                Ok(AddressAndValue(address, value))
            })
        }
        _ => unreachable!(),
    })
}

#[cfg(test)]
mod core_writer_payload_tests {
    use super::*;

    #[test]
    fn every_active_static_action_has_a_tuple() {
        for id in 0..=18 {
            let expected = is_core_writer_action_id_active(id) && id != 9;
            assert_eq!(core_writer_action_words(id).is_some(), expected, "{id}");
            assert_eq!(split_core_writer_payload(id, &[0; 224]).is_some(), expected);
        }
    }

    #[test]
    fn splits_a_limit_order() {
        let mut payload = [0u8; 224];
        payload[31] = 7; // asset
        payload[63] = 2; // any nonzero byte is true
        payload[208..].fill(0xff); // 128-bit client order ID
        let words = split_core_writer_payload(1, &payload).unwrap().unwrap();
        assert_eq!(words.len(), 7);
        assert_eq!(words[0], [0, 0, 0, 7]);
        assert_eq!(words[1], [2]);
        assert_eq!(words[6], [0xff; 16]);
    }

    #[test]
    fn rejects_padding_and_short_payloads() {
        for id in CORE_WRITER_ACTIVE_ACTION_IDS {
            let Some(words) = core_writer_action_words(id) else {
                continue;
            };
            let size = 32 * words.len();
            let run = |payload: &[u8]| split_core_writer_payload(id, payload).unwrap().err();
            assert_eq!(run(&vec![0; size]), None);
            assert_eq!(run(&vec![1; size - 1]), Some(IntegerReadError::Truncated));
            for (i, word) in words.iter().enumerate() {
                let mut payload = vec![0; size + 1];
                payload[size] = 1; // ignored trailing byte
                let last = 32 * i + word.padding() - 1;
                payload[last] = 1;
                assert_eq!(
                    run(&payload),
                    Some(IntegerReadError::NonCanonical),
                    "{id}:{i}"
                );
                payload[last] = 0;
                payload[last + 1] = 1;
                assert_eq!(run(&payload), None, "{id}:{i}");
            }
        }
    }
}

#[cfg(test)]
mod action9_tests {
    use super::*;

    fn payload(address: [u8; 20], string: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 96];
        out[12..32].copy_from_slice(&address);
        out[63] = 64;
        out[95] = u8::try_from(string.len()).unwrap();
        out.extend_from_slice(string);
        out
    }

    #[test]
    fn decodes_empty_unicode_and_255_byte_strings() {
        for string in [&b""[..], "vault-🚀".as_bytes(), &vec![b'x'; 255]] {
            let input = payload([0x11; 20], string);
            assert_eq!(
                decode_core_writer_action9(&input),
                Ok(CoreWriterAction9 {
                    address: [0x11; 20],
                    string: core::str::from_utf8(string).unwrap()
                })
            );
        }
    }

    #[test]
    fn enforces_the_head_check_and_string_limit() {
        for length in 0..96 {
            assert_eq!(
                decode_core_writer_action9(&vec![0; length]),
                Err(CoreWriterAction9Error::Truncated)
            );
        }
        let mut input = payload([0; 20], b"ok");
        input[11] = 1;
        assert_eq!(
            decode_core_writer_action9(&input),
            Err(CoreWriterAction9Error::NonCanonicalAddress)
        );
        input[11] = 0;
        input[63] = 63;
        assert_eq!(
            decode_core_writer_action9(&input),
            Err(CoreWriterAction9Error::InvalidTailOffset)
        );
        let mut input = payload([0; 20], b"");
        input[94] = 1;
        assert_eq!(
            decode_core_writer_action9(&input),
            Err(CoreWriterAction9Error::StringTooLong)
        );
    }

    #[test]
    fn rejects_truncation_and_invalid_utf8() {
        let mut input = payload([0; 20], b"hello");
        input[95] = 6;
        assert_eq!(
            decode_core_writer_action9(&input),
            Err(CoreWriterAction9Error::Truncated)
        );
        let input = payload([0; 20], &[0xff]);
        assert_eq!(
            decode_core_writer_action9(&input),
            Err(CoreWriterAction9Error::InvalidUtf8)
        );
    }

    #[test]
    fn trailing_and_nonzero_padding_bytes_are_ignored() {
        let mut input = payload([0x22; 20], b"abc");
        input.extend_from_slice(&[0xff; 4]);
        assert_eq!(
            decode_core_writer_action9(&input),
            Ok(CoreWriterAction9 {
                address: [0x22; 20],
                string: "abc"
            })
        );
    }
}
