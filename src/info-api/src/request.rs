//! Complete 55-variant `InfoRequest` and 2-variant `FileSnapshotRequest` wire schemas
//! recovered statically from node #115:
//! - `.data.rel.ro` `0x643a9e0..0x643ad50` (55 `InfoRequest` variant names)
//! - `0x2744200..0x2744bfa` (`InfoRequest` serde variant matcher, `mov ecx, 0x37`)
//! - `0x273bf30..0x273ebc0` (`InfoRequest` internally tagged `type` serializer, jump table `0x5f45d0`)
//! - `.data.rel.ro` `0x643ad50..0x643ad70` (2 `FileSnapshotRequest` variant names)

use node115_json_error_position::position as json_error_position;
use node115_json_string_scanner::{scan as scan_json_string, Output as ScanOutput};

/// Tag key used by internally-tagged `InfoRequest` JSON objects (`0x45a144` in `0x273bf30`).
pub const INFO_REQUEST_TAG_KEY: &str = "type";

/// Exact variant count of `InfoRequest` in node #115 (`0x37` = 55).
pub const INFO_REQUEST_VARIANT_COUNT: usize = 55;

/// All 55 `InfoRequest` variants in exact node #115 discriminant order (`0..=54`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum InfoRequestKind {
    FileSnapshot = 0,
    WebData2 = 1,
    WebData3 = 2,
    Meta = 3,
    SpotMeta = 4,
    OutcomeMeta = 5,
    OutcomeDeployerLimits = 6,
    ClearinghouseState = 7,
    SpotClearinghouseState = 8,
    OpenOrders = 9,
    ExchangeStatus = 10,
    FrontendOpenOrders = 11,
    ActiveAssetData = 12,
    MaxMarketOrderNtls = 13,
    VaultSummaries = 14,
    UserVaultEquities = 15,
    LeadingVaults = 16,
    ExtraAgents = 17,
    SubAccounts = 18,
    SubAccounts2 = 19,
    UserFees = 20,
    UserRateLimit = 21,
    SpotDeployState = 22,
    SpotPairDeployAuctionStatus = 23,
    PerpDeployAuctionStatus = 24,
    Votes = 25,
    Delegations = 26,
    DelegatorSummary = 27,
    MaxBuilderFee = 28,
    UserToMultiSigSigners = 29,
    UserRole = 30,
    PerpsAtOpenInterestCap = 31,
    PerpDexLimits = 32,
    ValidatorL1Votes = 33,
    MarginTable = 34,
    PerpDexs = 35,
    AllPerpMetas = 36,
    UserDexAbstraction = 37,
    PerpDexStatus = 38,
    BorrowLendUserState = 39,
    BorrowLendReserveState = 40,
    AllBorrowLendReserveStates = 41,
    UserAbstraction = 42,
    PerpAnnotation = 43,
    PerpCategories = 44,
    PerpConciseAnnotations = 45,
    TokenAnnotation = 46,
    TokenConciseAnnotations = 47,
    SettledOutcome = 48,
    SettledQuestion = 49,
    ApprovedBuilders = 50,
    GossipPriorityAuctionStatus = 51,
    OutcomeTemplates = 52,
    Aqav2InterestHistory = 53,
    UserStarState = 54,
}

/// Complete ordered table of all 55 `InfoRequestKind` variants.
pub const ALL_INFO_REQUEST_KINDS: [InfoRequestKind; INFO_REQUEST_VARIANT_COUNT] = [
    InfoRequestKind::FileSnapshot,
    InfoRequestKind::WebData2,
    InfoRequestKind::WebData3,
    InfoRequestKind::Meta,
    InfoRequestKind::SpotMeta,
    InfoRequestKind::OutcomeMeta,
    InfoRequestKind::OutcomeDeployerLimits,
    InfoRequestKind::ClearinghouseState,
    InfoRequestKind::SpotClearinghouseState,
    InfoRequestKind::OpenOrders,
    InfoRequestKind::ExchangeStatus,
    InfoRequestKind::FrontendOpenOrders,
    InfoRequestKind::ActiveAssetData,
    InfoRequestKind::MaxMarketOrderNtls,
    InfoRequestKind::VaultSummaries,
    InfoRequestKind::UserVaultEquities,
    InfoRequestKind::LeadingVaults,
    InfoRequestKind::ExtraAgents,
    InfoRequestKind::SubAccounts,
    InfoRequestKind::SubAccounts2,
    InfoRequestKind::UserFees,
    InfoRequestKind::UserRateLimit,
    InfoRequestKind::SpotDeployState,
    InfoRequestKind::SpotPairDeployAuctionStatus,
    InfoRequestKind::PerpDeployAuctionStatus,
    InfoRequestKind::Votes,
    InfoRequestKind::Delegations,
    InfoRequestKind::DelegatorSummary,
    InfoRequestKind::MaxBuilderFee,
    InfoRequestKind::UserToMultiSigSigners,
    InfoRequestKind::UserRole,
    InfoRequestKind::PerpsAtOpenInterestCap,
    InfoRequestKind::PerpDexLimits,
    InfoRequestKind::ValidatorL1Votes,
    InfoRequestKind::MarginTable,
    InfoRequestKind::PerpDexs,
    InfoRequestKind::AllPerpMetas,
    InfoRequestKind::UserDexAbstraction,
    InfoRequestKind::PerpDexStatus,
    InfoRequestKind::BorrowLendUserState,
    InfoRequestKind::BorrowLendReserveState,
    InfoRequestKind::AllBorrowLendReserveStates,
    InfoRequestKind::UserAbstraction,
    InfoRequestKind::PerpAnnotation,
    InfoRequestKind::PerpCategories,
    InfoRequestKind::PerpConciseAnnotations,
    InfoRequestKind::TokenAnnotation,
    InfoRequestKind::TokenConciseAnnotations,
    InfoRequestKind::SettledOutcome,
    InfoRequestKind::SettledQuestion,
    InfoRequestKind::ApprovedBuilders,
    InfoRequestKind::GossipPriorityAuctionStatus,
    InfoRequestKind::OutcomeTemplates,
    InfoRequestKind::Aqav2InterestHistory,
    InfoRequestKind::UserStarState,
];

impl InfoRequestKind {
    /// Exact JSON `"type"` string serialized and matched by node #115.
    #[must_use]
    pub const fn as_wire_name(self) -> &'static str {
        match self {
            Self::FileSnapshot => "fileSnapshot",
            Self::WebData2 => "webData2",
            Self::WebData3 => "webData3",
            Self::Meta => "meta",
            Self::SpotMeta => "spotMeta",
            Self::OutcomeMeta => "outcomeMeta",
            Self::OutcomeDeployerLimits => "outcomeDeployerLimits",
            Self::ClearinghouseState => "clearinghouseState",
            Self::SpotClearinghouseState => "spotClearinghouseState",
            Self::OpenOrders => "openOrders",
            Self::ExchangeStatus => "exchangeStatus",
            Self::FrontendOpenOrders => "frontendOpenOrders",
            Self::ActiveAssetData => "activeAssetData",
            Self::MaxMarketOrderNtls => "maxMarketOrderNtls",
            Self::VaultSummaries => "vaultSummaries",
            Self::UserVaultEquities => "userVaultEquities",
            Self::LeadingVaults => "leadingVaults",
            Self::ExtraAgents => "extraAgents",
            Self::SubAccounts => "subAccounts",
            Self::SubAccounts2 => "subAccounts2",
            Self::UserFees => "userFees",
            Self::UserRateLimit => "userRateLimit",
            Self::SpotDeployState => "spotDeployState",
            Self::SpotPairDeployAuctionStatus => "spotPairDeployAuctionStatus",
            Self::PerpDeployAuctionStatus => "perpDeployAuctionStatus",
            Self::Votes => "votes",
            Self::Delegations => "delegations",
            Self::DelegatorSummary => "delegatorSummary",
            Self::MaxBuilderFee => "maxBuilderFee",
            Self::UserToMultiSigSigners => "userToMultiSigSigners",
            Self::UserRole => "userRole",
            Self::PerpsAtOpenInterestCap => "perpsAtOpenInterestCap",
            Self::PerpDexLimits => "perpDexLimits",
            Self::ValidatorL1Votes => "validatorL1Votes",
            Self::MarginTable => "marginTable",
            Self::PerpDexs => "perpDexs",
            Self::AllPerpMetas => "allPerpMetas",
            Self::UserDexAbstraction => "userDexAbstraction",
            Self::PerpDexStatus => "perpDexStatus",
            Self::BorrowLendUserState => "borrowLendUserState",
            Self::BorrowLendReserveState => "borrowLendReserveState",
            Self::AllBorrowLendReserveStates => "allBorrowLendReserveStates",
            Self::UserAbstraction => "userAbstraction",
            Self::PerpAnnotation => "perpAnnotation",
            Self::PerpCategories => "perpCategories",
            Self::PerpConciseAnnotations => "perpConciseAnnotations",
            Self::TokenAnnotation => "tokenAnnotation",
            Self::TokenConciseAnnotations => "tokenConciseAnnotations",
            Self::SettledOutcome => "settledOutcome",
            Self::SettledQuestion => "settledQuestion",
            Self::ApprovedBuilders => "approvedBuilders",
            Self::GossipPriorityAuctionStatus => "gossipPriorityAuctionStatus",
            Self::OutcomeTemplates => "outcomeTemplates",
            Self::Aqav2InterestHistory => "aqav2InterestHistory",
            Self::UserStarState => "userStarState",
        }
    }

    /// Exact discriminant index `0..=54` in `.data.rel.ro` `0x643a9e0` and jump table `0x5f45d0`.
    #[must_use]
    pub const fn discriminant(self) -> u8 {
        self as u8
    }

    /// Look up by exact JSON `"type"` wire name.
    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        ALL_INFO_REQUEST_KINDS
            .into_iter()
            .find(|kind| kind.as_wire_name() == name)
    }

    /// Exact payload field names emitted after `"type"` by `0x273bf30` in node #115.
    #[must_use]
    pub const fn payload_fields(self) -> &'static [&'static str] {
        match self {
            Self::FileSnapshot => &["request", "outPath", "includeHeightInOutput"],
            Self::WebData2
            | Self::WebData3
            | Self::UserVaultEquities
            | Self::LeadingVaults
            | Self::ExtraAgents
            | Self::SubAccounts2
            | Self::UserFees
            | Self::UserRateLimit
            | Self::SpotDeployState
            | Self::Votes
            | Self::Delegations
            | Self::DelegatorSummary
            | Self::UserToMultiSigSigners
            | Self::UserRole
            | Self::UserDexAbstraction
            | Self::BorrowLendUserState
            | Self::UserAbstraction
            | Self::ApprovedBuilders
            | Self::UserStarState => &["user"],
            Self::Meta
            | Self::PerpsAtOpenInterestCap
            | Self::PerpDexLimits
            | Self::PerpDexStatus => &["dex"],
            Self::SpotMeta => &["includeDebugDetails"],
            Self::OutcomeMeta
            | Self::ExchangeStatus
            | Self::MaxMarketOrderNtls
            | Self::SpotPairDeployAuctionStatus
            | Self::PerpDeployAuctionStatus
            | Self::ValidatorL1Votes
            | Self::PerpDexs
            | Self::AllPerpMetas
            | Self::AllBorrowLendReserveStates
            | Self::PerpCategories
            | Self::PerpConciseAnnotations
            | Self::TokenConciseAnnotations
            | Self::GossipPriorityAuctionStatus
            | Self::OutcomeTemplates => &[],
            Self::OutcomeDeployerLimits => &["venue"],
            Self::ClearinghouseState
            | Self::OpenOrders
            | Self::FrontendOpenOrders
            | Self::SubAccounts => &["user", "dex"],
            Self::SpotClearinghouseState => &["user", "ignorePortfolioMargin"],
            Self::ActiveAssetData => &["user", "coin"],
            Self::VaultSummaries => &["leader"],
            Self::MaxBuilderFee => &["user", "builder"],
            Self::MarginTable => &["dex", "id"],
            Self::BorrowLendReserveState
            | Self::TokenAnnotation
            | Self::Aqav2InterestHistory => &["token"],
            Self::PerpAnnotation => &["coin"],
            Self::SettledOutcome => &["outcome", "only_use_db"],
            Self::SettledQuestion => &["question", "only_use_db"],
        }
    }

    /// Exact serde `serialize_map` entry count passed in `edx` by `0x273bf30` (`1 + payload_fields().len()`).
    #[must_use]
    pub const fn serialized_map_entries(self) -> usize {
        1 + self.payload_fields().len()
    }

    /// Name passed to the request service, from the 55-entry table read by `0x2ed5280`.
    ///
    /// Three variants say `Bole` here and `borrowLend` on the wire.
    #[must_use]
    pub fn log_name(self) -> String {
        let variant = format!("{self:?}").replace("BorrowLend", "Bole");
        format!("InfoRequest::{variant}")
    }

    /// Base weight recorded for the request, from the 55-entry table at `0x618238` (`0x2e3ed10`).
    #[must_use]
    pub const fn base_weight(self) -> u64 {
        match self {
            Self::ClearinghouseState
            | Self::SpotClearinghouseState
            | Self::ExchangeStatus
            | Self::ExtraAgents => 2,
            Self::FileSnapshot
            | Self::WebData3
            | Self::UserRole
            | Self::ValidatorL1Votes
            | Self::PerpDexs
            | Self::AllBorrowLendReserveStates
            | Self::OutcomeTemplates => 60,
            _ => 20,
        }
    }

    /// True if this variant requires localhost access (`fileSnapshot`).
    #[must_use]
    pub const fn requires_localhost(self) -> bool {
        matches!(self, Self::FileSnapshot)
    }
}

/// 2-variant `FileSnapshotRequest` enum observed at `.data.rel.ro` `0x643ad50..0x643ad70`
/// (matched by `0x2744c00..0x2744d62`, `variant index 0 <= i < 2`).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(u8)]
pub enum FileSnapshotKind {
    ReferrerStates = 0,
    L4Snapshots = 1,
}

impl FileSnapshotKind {
    #[must_use]
    pub const fn as_wire_name(self) -> &'static str {
        match self {
            Self::ReferrerStates => "referrerStates",
            Self::L4Snapshots => "l4Snapshots",
        }
    }

    #[must_use]
    pub fn from_wire_name(name: &str) -> Option<Self> {
        match name {
            "referrerStates" => Some(Self::ReferrerStates),
            "l4Snapshots" => Some(Self::L4Snapshots),
            _ => None,
        }
    }

    /// Declared payload fields in serializer order. The two selection flags sit
    /// immediately after `l4Snapshots` at `.rodata` `0x5f65cb`; the variant also
    /// declares the optional `coin` and the defaulted `includeL4Details` flag,
    /// which the handler validates (and rejects repeats of) like the flags.
    #[must_use]
    pub const fn payload_fields(self) -> &'static [&'static str] {
        match self {
            Self::ReferrerStates => &[],
            Self::L4Snapshots => &[
                "includeUsers",
                "includeTriggerOrders",
                "coin",
                "includeL4Details",
            ],
        }
    }
}

/// Errors produced when inspecting the `"type"` discriminator of a raw JSON `/info` body.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RequestParseError {
    /// Malformed JSON syntax at `(line, column)` computed by `node115-json-error-position`.
    Syntax {
        scanner_code: Option<u64>,
        line: u64,
        column: u64,
    },
    /// Top-level JSON value is not a JSON object (`{ ... }`).
    NotObject { line: u64, column: u64 },
    /// Object has no top-level `"type"` string field.
    MissingTypeField,
    /// `"type"` value was not a valid UTF-8 string.
    InvalidUtf8Type { line: u64, column: u64 },
    /// `"type"` string does not match any of the 55 node #115 `InfoRequest` variants.
    UnknownVariant(String),
}

fn syntax_err(input: &[u8], cursor: usize, scanner_code: Option<u64>) -> RequestParseError {
    let clamped = cursor.min(input.len());
    let (line, column) = json_error_position(input, clamped).unwrap_or((1, 0));
    RequestParseError::Syntax {
        scanner_code,
        line,
        column,
    }
}

fn skip_ws(input: &[u8], cursor: &mut usize) {
    while let Some(&b) = input.get(*cursor) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *cursor += 1;
        } else {
            break;
        }
    }
}


/// Scan a string body (the cursor is past the opening quote at
/// `start`) and require the decoded bytes to be valid UTF-8. The byte
/// scanner deliberately does not assert that unescaped input is valid
/// UTF-8, but a JSON text is Unicode: the serde enum this mirrors
/// rejects a body whose keys or skipped string values carry invalid
/// UTF-8, so dispatching on the `type` tag of such a body would
/// accept a request the node refuses.
fn scan_string_utf8(
    input: &[u8],
    cursor: &mut usize,
    scratch: &mut Vec<u8>,
    start: usize,
) -> Result<Vec<u8>, RequestParseError> {
    scratch.clear();
    let bytes = match scan_json_string(input, cursor, scratch)
        .map_err(|e| syntax_err(input, *cursor, Some(e.code)))?
    {
        ScanOutput::Borrowed(b) | ScanOutput::Scratch(b) => b.to_vec(),
    };
    if std::str::from_utf8(&bytes).is_err() {
        return Err(syntax_err(input, start, None));
    }
    Ok(bytes)
}

/// #115 initializes a budget of 128 (0x2e45c13). Each open container
/// decrements it before testing for zero (0x26f9161, 0x2632117, 0x2632458).
/// Thus 127 containers can be open at once, including the request object.
const MAX_OPEN_CONTAINERS: usize = 127;

fn skip_json_value(
    input: &[u8],
    cursor: &mut usize,
    depth: usize,
) -> Result<(), RequestParseError> {
    skip_ws(input, cursor);
    let Some(&b) = input.get(*cursor) else {
        return Err(syntax_err(input, *cursor, Some(4)));
    };
    match b {
        b'"' => {
            let start = *cursor;
            *cursor += 1;
            let mut scratch = Vec::new();
            scan_string_utf8(input, cursor, &mut scratch, start)?;
            Ok(())
        }
        b'{' => {
            if depth >= MAX_OPEN_CONTAINERS {
                return Err(syntax_err(input, *cursor, None));
            }
            *cursor += 1;
            skip_ws(input, cursor);
            if input.get(*cursor) == Some(&b'}') {
                *cursor += 1;
                return Ok(());
            }
            loop {
                skip_ws(input, cursor);
                if input.get(*cursor) != Some(&b'"') {
                    return Err(syntax_err(input, *cursor, None));
                }
                let key_start = *cursor;
                *cursor += 1;
                let mut scratch = Vec::new();
                scan_string_utf8(input, cursor, &mut scratch, key_start)?;
                skip_ws(input, cursor);
                if input.get(*cursor) != Some(&b':') {
                    return Err(syntax_err(input, *cursor, None));
                }
                *cursor += 1;
                skip_json_value(input, cursor, depth + 1)?;
                skip_ws(input, cursor);
                match input.get(*cursor) {
                    Some(b',') => *cursor += 1,
                    Some(b'}') => {
                        *cursor += 1;
                        return Ok(());
                    }
                    _ => return Err(syntax_err(input, *cursor, None)),
                }
            }
        }
        b'[' => {
            if depth >= MAX_OPEN_CONTAINERS {
                return Err(syntax_err(input, *cursor, None));
            }
            *cursor += 1;
            skip_ws(input, cursor);
            if input.get(*cursor) == Some(&b']') {
                *cursor += 1;
                return Ok(());
            }
            loop {
                skip_json_value(input, cursor, depth + 1)?;
                skip_ws(input, cursor);
                match input.get(*cursor) {
                    Some(b',') => *cursor += 1,
                    Some(b']') => {
                        *cursor += 1;
                        return Ok(());
                    }
                    _ => return Err(syntax_err(input, *cursor, None)),
                }
            }
        }
        _ => {
            let start = *cursor;
            while let Some(&c) = input.get(*cursor) {
                if matches!(c, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                *cursor += 1;
            }
            if *cursor == start || !valid_json_primitive(&input[start..*cursor]) {
                // A skipped field still has to be a JSON value: a bare
                // token that is not true/false/null or a JSON number
                // (`tru`, `12abc`, `01`, `+1`, `NaN`) is malformed
                // JSON, not a field the dispatcher may ignore.
                return Err(syntax_err(input, start, None));
            }
            Ok(())
        }
    }
}

/// Whether a bare (unquoted) token is a JSON primitive: `true`,
/// `false`, `null`, or a number in the JSON grammar
/// `-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?`.
fn valid_json_primitive(token: &[u8]) -> bool {
    if matches!(token, b"true" | b"false" | b"null") {
        return true;
    }
    let mut i = usize::from(token.first() == Some(&b'-'));
    let start = i;
    // Integer part: a single zero, or a non-zero digit then digits.
    match token.get(i) {
        Some(b'0') => i += 1,
        Some(b'1'..=b'9') => {
            i += 1;
            while token.get(i).is_some_and(u8::is_ascii_digit) {
                i += 1;
            }
        }
        _ => return false,
    }
    let integer_digits = i - start;
    // Fraction part.
    if token.get(i) == Some(&b'.') {
        i += 1;
        if !token.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while token.get(i).is_some_and(u8::is_ascii_digit) {
            i += 1;
        }
    }
    let mantissa = &token[start..i];
    let mut exponent = 0i32;
    if matches!(token.get(i), Some(b'e' | b'E')) {
        i += 1;
        let negative = token.get(i) == Some(&b'-');
        if matches!(token.get(i), Some(b'+' | b'-')) {
            i += 1;
        }
        if !token.get(i).is_some_and(u8::is_ascii_digit) {
            return false;
        }
        while let Some(&digit @ b'0'..=b'9') = token.get(i) {
            exponent = exponent
                .saturating_mul(10)
                .saturating_add(i32::from(digit - b'0'));
            i += 1;
        }
        if negative {
            exponent = -exponent;
        }
    }
    i == token.len() && finite_json_number(mantissa, integer_digits, exponent)
}

/// Ignored fields still pass through #115's number reader at 0x1d761f0.
/// Keep the longest u64 prefix. Each discarded integer digit raises the
/// scale, while only retained fractional digits lower it.
fn finite_json_number(mantissa: &[u8], integer_digits: usize, exponent: i32) -> bool {
    if integer_digits <= 308 && exponent <= 0 {
        return true;
    }
    let mut prefix = 0u64;
    let mut places = integer_digits as i64;
    for &b in mantissa {
        if b == b'.' {
            continue;
        }
        let Some(next) = prefix
            .checked_mul(10)
            .and_then(|x| x.checked_add(u64::from(b - b'0')))
        else {
            break;
        };
        prefix = next;
        places -= 1;
    }

    // At scale 288 even u64::MAX fits. From 289 through 308 the
    // rounded product can overflow (0x1d768ff). Zero always fits.
    const LARGE_POWERS: [f64; 20] = [
        1e289, 1e290, 1e291, 1e292, 1e293, 1e294, 1e295, 1e296, 1e297, 1e298,
        1e299, 1e300, 1e301, 1e302, 1e303, 1e304, 1e305, 1e306, 1e307, 1e308,
    ];
    match places + i64::from(exponent) {
        ..=288 => true,
        power @ 289..=308 => (prefix as f64 * LARGE_POWERS[(power - 289) as usize]).is_finite(),
        _ => prefix == 0,
    }
}

/// Parse the top-level `"type"` discriminator of a `/info` JSON request body using
/// node #115's strict string scanner (`node115-json-string-scanner`) and line/column
/// locator (`node115-json-error-position`).
pub fn parse_info_request_kind(json_body: &[u8]) -> Result<InfoRequestKind, RequestParseError> {
    let (kind, duplicate) = scan_info_request(json_body)?;
    if let Some(pos) = duplicate {
        return Err(syntax_err(json_body, pos, None));
    }
    Ok(kind)
}

/// A rejected discriminator can still be a complete JSON value (e.g.
/// a repeated tag). Use the same scanner as skipped payload fields to
/// distinguish syntax from data errors and bound the first value.
pub(crate) fn first_json_value(body: &[u8]) -> Option<&[u8]> {
    let mut end = 0;
    skip_json_value(body, &mut end, 0).ok()?;
    Some(&body[..end])
}

/// Preserve the location of a repeated declared field for parser diagnostics.
/// The HTTP handler treats that case as a deserialization failure (0x1fbf17a).
fn scan_info_request(
    json_body: &[u8],
) -> Result<(InfoRequestKind, Option<usize>), RequestParseError> {
    let mut cursor = 0usize;
    skip_ws(json_body, &mut cursor);
    if json_body.get(cursor) != Some(&b'{') {
        let (line, column) = json_error_position(json_body, cursor.min(json_body.len())).unwrap_or((1, 0));
        return Err(RequestParseError::NotObject { line, column });
    }
    cursor += 1;
    skip_ws(json_body, &mut cursor);
    if json_body.get(cursor) == Some(&b'}') {
        cursor += 1;
        skip_ws(json_body, &mut cursor);
        if cursor != json_body.len() {
            return Err(syntax_err(json_body, cursor, None));
        }
        return Err(RequestParseError::MissingTypeField);
    }

    let mut scratch = Vec::new();
    let mut found_type: Option<String> = None;
    // Payload-field keys seen so far, and the first repeat of each.
    // Only names some variant declares are tracked, so both lists stay
    // bounded by the union of `payload_fields()` however large the
    // body is; unknown keys are ignored exactly as serde ignores them.
    let mut seen_payload_keys: Vec<Vec<u8>> = Vec::new();
    let mut duplicate_payload_keys: Vec<(Vec<u8>, usize)> = Vec::new();
    loop {
        skip_ws(json_body, &mut cursor);
        if json_body.get(cursor) != Some(&b'"') {
            return Err(syntax_err(json_body, cursor, None));
        }
        let key_pos = cursor;
        cursor += 1;
        let key_bytes = scan_string_utf8(json_body, &mut cursor, &mut scratch, key_pos)?;
        skip_ws(json_body, &mut cursor);
        if json_body.get(cursor) != Some(&b':') {
            return Err(syntax_err(json_body, cursor, None));
        }
        cursor += 1;
        skip_ws(json_body, &mut cursor);

        if key_bytes == INFO_REQUEST_TAG_KEY.as_bytes() {
            // The internally tagged serde enum this mirrors rejects a
            // second `type` tag (duplicate field); silently keeping
            // the last one would dispatch a body the node refuses,
            // e.g. {"type":"bogus","type":"meta"}.
            if found_type.is_some() {
                return Err(syntax_err(json_body, cursor, None));
            }
            if json_body.get(cursor) != Some(&b'"') {
                return Err(syntax_err(json_body, cursor, None));
            }
            let value_pos = cursor;
            cursor += 1;
            scratch.clear();
            let val_bytes = match scan_json_string(json_body, &mut cursor, &mut scratch)
                .map_err(|e| syntax_err(json_body, cursor, Some(e.code)))?
            {
                ScanOutput::Borrowed(b) | ScanOutput::Scratch(b) => b.to_vec(),
            };
            let val_str = String::from_utf8(val_bytes).map_err(|_| {
                let (line, column) = json_error_position(json_body, value_pos).unwrap_or((1, 0));
                RequestParseError::InvalidUtf8Type { line, column }
            })?;
            found_type = Some(val_str);
        } else {
            if ALL_INFO_REQUEST_KINDS.into_iter().any(|kind| {
                kind.payload_fields()
                    .iter()
                    .any(|f| f.as_bytes() == key_bytes.as_slice())
            })
            {
                if seen_payload_keys.contains(&key_bytes) {
                    if !duplicate_payload_keys.iter().any(|(k, _)| *k == key_bytes) {
                        duplicate_payload_keys.push((key_bytes.clone(), key_pos));
                    }
                } else {
                    seen_payload_keys.push(key_bytes.clone());
                }
            }
            // The outer object is already open. The whole-value reader
            // starts at zero because it consumes that brace itself.
            skip_json_value(json_body, &mut cursor, 1)?;
        }

        skip_ws(json_body, &mut cursor);
        match json_body.get(cursor) {
            Some(b',') => cursor += 1,
            Some(b'}') => {
                cursor += 1;
                break;
            }
            _ => return Err(syntax_err(json_body, cursor, None)),
        }
    }

    skip_ws(json_body, &mut cursor);
    if cursor != json_body.len() {
        return Err(syntax_err(json_body, cursor, None));
    }

    let wire = found_type.ok_or(RequestParseError::MissingTypeField)?;
    let kind = InfoRequestKind::from_wire_name(&wire)
        .ok_or(RequestParseError::UnknownVariant(wire))?;
    // The internally tagged serde enum this mirrors also rejects a
    // repeated payload field of the resolved variant (duplicate
    // field), wherever it sits relative to the `type` tag; keeping
    // whichever value a later reader picks would dispatch a body the
    // node refuses, e.g. {"type":"meta","dex":null,"dex":"perp"}.
    // A repeat of a name this variant does not declare is an unknown
    // field, which serde ignores, so it stays accepted.
    let duplicate = duplicate_payload_keys
        .iter()
        .find(|(k, _)| kind.payload_fields().iter().any(|f| f.as_bytes() == k.as_slice()))
        .map(|(_, pos)| *pos);
    Ok((kind, duplicate))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Entry lengths of the node table at `0x641928`, in tag order.
    const LOG_NAME_LENGTHS: [usize; INFO_REQUEST_VARIANT_COUNT] = [
        25, 21, 21, 17, 21, 24, 34, 31, 35, 23, 27, 31, 28, 31, 27, 30, 26, 24, 24, 25, 21, 26, 28,
        40, 36, 18, 24, 29, 26, 34, 21, 35, 26, 29, 24, 21, 25, 31, 26, 26, 29, 33, 28, 27, 27, 35,
        28, 36, 27, 28, 29, 40, 29, 33, 26,
    ];

    #[test]
    fn log_names_have_the_node_lengths() {
        let lengths = ALL_INFO_REQUEST_KINDS.map(|kind| kind.log_name().len());
        assert_eq!(lengths, LOG_NAME_LENGTHS);
        assert_eq!(
            InfoRequestKind::BorrowLendUserState.log_name(),
            "InfoRequest::BoleUserState"
        );
        assert_eq!(
            InfoRequestKind::Aqav2InterestHistory.log_name(),
            "InfoRequest::Aqav2InterestHistory"
        );
    }

    #[test]
    fn base_weights_match_the_node_table() {
        let tags = |weight| -> Vec<u8> {
            let kinds = ALL_INFO_REQUEST_KINDS.into_iter();
            kinds
                .filter(|k| k.base_weight() == weight)
                .map(InfoRequestKind::discriminant)
                .collect()
        };
        assert_eq!(tags(2), [7, 8, 10, 17]);
        assert_eq!(tags(60), [0, 2, 30, 33, 35, 41, 52]);
        assert_eq!(tags(20).len(), 44);
    }

    #[test]
    fn malformed_primitive_fields_are_syntax_errors() {
        // Skipped non-`type` fields must still be JSON values, at the
        // top level and nested in objects/arrays.
        for bad in [
            &br#"{"type":"meta","x":tru}"#[..],
            br#"{"type":"meta","x":nulL}"#,
            br#"{"type":"meta","x":12abc}"#,
            br#"{"type":"meta","x":01}"#,
            br#"{"type":"meta","x":+1}"#,
            br#"{"type":"meta","x":NaN}"#,
            br#"{"type":"meta","x":1e}"#,
            br#"{"type":"meta","x":{"y":-}}"#,
            br#"{"type":"meta","x":[truex]}"#,
        ] {
            assert!(
                matches!(
                    parse_info_request_kind(bad),
                    Err(RequestParseError::Syntax { .. })
                ),
                "{bad:?}"
            );
        }
        for good in [
            &br#"{"type":"meta","x":true}"#[..],
            br#"{"type":"meta","x":false}"#,
            br#"{"type":"meta","x":null}"#,
            br#"{"type":"meta","x":0}"#,
            br#"{"type":"meta","x":-0.5e+10}"#,
            br#"{"type":"meta","x":[1,2.5,-3E-2]}"#,
        ] {
            assert_eq!(
                parse_info_request_kind(good),
                Ok(InfoRequestKind::Meta),
                "{good:?}"
            );
        }
    }

    #[test]
    fn duplicate_type_tag_is_a_syntax_error() {
        // The internally tagged enum rejects a second `type` tag
        // instead of dispatching on whichever value came last.
        for bad in [
            &br#"{"type":"bogus","type":"meta"}"#[..],
            br#"{"type":"meta","type":"meta"}"#,
            br#"{"type":"meta","dex":null,"type":"webData2"}"#,
        ] {
            assert!(
                matches!(
                    parse_info_request_kind(bad),
                    Err(RequestParseError::Syntax { .. })
                ),
                "{bad:?}"
            );
        }
        assert_eq!(
            parse_info_request_kind(br#"{"dex":null,"type":"meta"}"#),
            Ok(InfoRequestKind::Meta)
        );
    }

    #[test]
    fn duplicate_payload_field_is_a_syntax_error() {
        // The internally tagged enum rejects a repeated payload field
        // of the resolved variant, before or after the `type` tag and
        // however the key is escaped.
        for bad in [
            &br#"{"type":"meta","dex":null,"dex":"perp"}"#[..],
            br#"{"dex":null,"dex":"perp","type":"meta"}"#,
            br#"{"type":"meta","dex":null,"d\u0065x":"perp"}"#,
            br#"{"type":"webData2","user":"0x1","user":"0x2"}"#,
        ] {
            assert!(
                matches!(
                    parse_info_request_kind(bad),
                    Err(RequestParseError::Syntax { .. })
                ),
                "{bad:?}"
            );
        }
        // A repeated name the resolved variant does not declare is an
        // unknown field, which serde ignores; a single payload field
        // still parses.
        for good in [
            &br#"{"type":"meta","dex":null,"user":"0x1","user":"0x2"}"#[..],
            br#"{"type":"meta","x":1,"x":2}"#,
            br#"{"dex":null,"type":"meta"}"#,
        ] {
            assert_eq!(
                parse_info_request_kind(good),
                Ok(InfoRequestKind::Meta),
                "{good:?}"
            );
        }
    }

    #[test]
    fn invalid_utf8_in_keys_and_skipped_strings_is_a_syntax_error() {
        // The byte scanner does not assert unescaped input is valid
        // UTF-8 and only the `type` value was checked, so invalid
        // UTF-8 in a key, a payload value, or a skipped string was
        // dispatched on even though the serde enum rejects the body.
        for bad in [
            &b"{\"type\":\"meta\",\"x\":\"\xff\"}"[..],
            b"{\"type\":\"meta\",\"dex\":\"\xc3\x28\"}",
            b"{\"\xff\":\"meta\",\"type\":\"meta\"}",
            b"{\"type\":\"meta\",\"x\":{\"\xfe\":1}}",
            b"{\"type\":\"meta\",\"x\":[\"\xc0\xaf\"]}",
        ] {
            assert!(
                matches!(
                    parse_info_request_kind(bad),
                    Err(RequestParseError::Syntax { .. })
                ),
                "{bad:?}"
            );
        }
        // Valid multibyte UTF-8 in keys and skipped strings still parses.
        for good in [
            &b"{\"type\":\"meta\",\"x\":\"caf\xc3\xa9\"}"[..],
            b"{\"caf\xc3\xa9\":1,\"type\":\"meta\"}",
        ] {
            assert_eq!(
                parse_info_request_kind(good),
                Ok(InfoRequestKind::Meta),
                "{good:?}"
            );
        }
    }

    #[test]
    fn skipped_numbers_must_fit_the_content_reader() {
        for (token, accepted) in [
            ("1.7976931348623157e308", true),
            ("1.7976931348623159e308", false),
            ("-1e309", false),
            ("0e99999999999", true),
            ("1e-99999999999", true),
            ("1e99999999999", false),
            (r#""1e309""#, true),
        ] {
            let body = format!(r#"{{"type":"meta","unused":[{token}]}}"#);
            assert_eq!(
                parse_info_request_kind(body.as_bytes()).is_ok(),
                accepted,
                "{token}"
            );
            assert_eq!(first_json_value(body.as_bytes()).is_some(), accepted, "{token}");
        }
    }

    #[test]
    fn deeply_nested_skipped_fields_are_syntax_errors_not_stack_overflows() {
        // At 126 levels below the root, both readers must still accept
        // a scalar and restore the budget for the next sibling.
        for (open, close, levels) in [
            ("[", "]", 126),
            (r#"{"y":"#, "}", 126),
            (r#"[{"y":"#, "}]", 63),
        ] {
            let nested = format!("{}1{}", open.repeat(levels), close.repeat(levels));
            let body = format!(r#"{{"x":{nested},"type":"meta","z":{nested}}}"#);
            assert_eq!(parse_info_request_kind(body.as_bytes()), Ok(InfoRequestKind::Meta));
            assert_eq!(first_json_value(body.as_bytes()), Some(body.as_bytes()));

            let extra = format!(r#"{{"type":"meta","x":[{nested}]}}"#);
            assert!(matches!(
                parse_info_request_kind(extra.as_bytes()),
                Err(RequestParseError::Syntax { .. })
            ));
            assert!(first_json_value(extra.as_bytes()).is_none());
        }

        // Reject well before exhausting the stack.
        let deep = format!(
            "{{\"type\":\"meta\",\"x\":{}1{}}}",
            "[".repeat(100_000),
            "]".repeat(100_000)
        );
        assert!(matches!(
            parse_info_request_kind(deep.as_bytes()),
            Err(RequestParseError::Syntax { .. })
        ));
    }

    #[test]
    fn empty_object_rejects_trailing_tokens_as_syntax_error() {
        for empty in [b"{}".as_slice(), b" { } ".as_slice()] {
            assert_eq!(
                parse_info_request_kind(empty),
                Err(RequestParseError::MissingTypeField),
                "{empty:?}"
            );
        }
        assert_eq!(
            parse_info_request_kind(b"{} trailing"),
            Err(RequestParseError::Syntax {
                scanner_code: None,
                line: 1,
                column: 3,
            })
        );
        for trailing in [b"{}{}".as_slice(), b"{},".as_slice()] {
            assert!(
                matches!(
                    parse_info_request_kind(trailing),
                    Err(RequestParseError::Syntax { .. })
                ),
                "{trailing:?}"
            );
        }
    }

    #[test]
    fn l4_snapshots_payload_fields_cover_every_declared_field() {
        // `coin` (optional) and `includeL4Details` (defaulted) are declared
        // fields of the variant, not unknown keys: the handler validates
        // their types and rejects repeats of either.
        assert_eq!(
            FileSnapshotKind::L4Snapshots.payload_fields(),
            ["includeUsers", "includeTriggerOrders", "coin", "includeL4Details"]
        );
        assert!(FileSnapshotKind::ReferrerStates.payload_fields().is_empty());
    }
}
