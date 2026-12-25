//! The fourteen fields emitted by the SpotMeta writer at 0x5a28380.
use super::super::super::state_records::Address;
use super::super::super::state_trackers::{Float, Spot};
use super::outcomes::OutcomeTracker;
use super::{
    BTreeMap, BTreeSet, Cursor, DateTime, Day, Encode, EvmContract, GuardError, Keys, Positive,
    ScalarError, SeqMap, Unexpected, User, Value, Wei, Writer, epoch, named_record, refuse_byte,
    text, wire,
};

named_record!(SpotMeta {
    spot_infos: Vec<SpotInfo> = "spot_infos",
    token_infos: Vec<TokenInfo> = "token_infos",
    token_id_to_token: BTreeMap<TokenId, u64> = "token_id_to_token",
    canonical_tokens2: Vec<u64> = "canonical_tokens2",
    allow_duplicate_token_names: bool = "allow_duplicate_token_names",
    token_to_approx_usdc_pxs: BTreeMap<u64, Positive> = "token_to_approx_usdc_pxs",
    liquid_base_tokens: BTreeSet<u64> = "liquid_base_tokens",
    token_name_to_canonical_deployer: BTreeMap<String, User> = "token_name_to_canonical_deployer",
    token_to_first_time_enabled_as_quote: BTreeMap<u64, DateTime> = "token_to_first_time_enabled_as_quote",
    liquid_quote_tokens: BTreeSet<u64> = "liquid_quote_tokens",
    quote_token_to_status: BTreeMap<u64, QuoteTokenStatus> = "quote_token_to_status",
    outr: OutcomeTracker = "outr",
    ta2: BTreeMap<u64, Aqav2TokenInfo> = "ta2",
    dtl: SeqMap<String> = "dtl",
});

named_record!(SpotInfo {
    tokens: (u64, u64) = "tokens",
    deploy_time: DateTime = "deploy_time",
});

named_record!(TokenInfo {
    deployer: Option<User> = "deployer",
    spec: TokenSpec = "spec",
    spots: Vec<Spot> = "spots",
    deploy_time: DateTime = "deploy_time",
    deploy_gas_wei: Wei = "deploy_gas_wei",
    deploy_gas_token: u64 = "deploy_gas_token",
    evm_contract: Option<EvmContract> = "evm_contract",
    full_name: Option<String> = "full_name",
    seeded_usdc: Option<Wei> = "seeded_usdc",
    non_circulating_users: BTreeSet<User> = "non_circulating_users",
    deployer_trading_fee_share: u64 = "deployer_trading_fee_share",
    frozen_users: Option<BTreeSet<User>> = "frozen_users",
    annotation: Option<Annotation> = "annotation" or None,
});

named_record!(TokenSpec {
    name: String = "name",
    sz_decimals: Decimals = "szDecimals",
    wei_decimals: Decimals = "weiDecimals",
});

named_record!(Annotation {
    last_update_time: DateTime = "l" or epoch(),
    category: String = "c" or String::new(),
    description: String = "d" or String::new(),
    display_name: Option<String> = "n" or None,
    keywords: Vec<String> = "k" or Vec::<String>::new(),
});

text_enum!(QuoteTokenStatus {
    Enabled = "Enabled",
    Disabled = "Disabled",
});

// tes and trs use lowercase address strings. tea and erc use bin8 with
// exactly 20 data bytes, even though all four fields hold the same width.
named_record!(Aqav2TokenInfo {
    tes: User = "tes",
    trs: User = "trs",
    tea: Address = "tea",
    erc: Address = "erc",
    ie: bool = "ie",
    wo: BTreeMap<Day, Wei> = "wo",
    ts: Wei = "ts",
    history: BTreeMap<Day, Aqav2DayHistory> = "h",
});

named_record!(Aqav2DayHistory {
    s: Wei = "s",
    r: Float = "r",
    i: Wei = "i",
    a: bool = "a",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decimals(pub u8);

impl Value for Decimals {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let n = u64::read(c, byte)?;
        u8::try_from(n)
            .map(Self)
            .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(n)).into())
    }
}

impl Encode for Decimals {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        u64::from(self.0).encode(w)
    }
}

/// A fixed 16-byte token id. Two lowercase hex digits per byte, in memory order.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TokenId(pub [u8; 16]);

impl Value for TokenId {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let digits = text(c)?.strip_prefix("0x").ok_or(GuardError::HexLength)?;
        if digits.len() != 32 {
            return Err(GuardError::HexLength);
        }
        for (i, b) in digits.bytes().enumerate() {
            if !matches!(b, b'0'..=b'9' | b'a'..=b'f') {
                return Err(GuardError::HexChar(char::from(b), i));
            }
        }
        let id = u128::from_str_radix(digits, 16).map_err(|_| GuardError::HexLength)?;
        Ok(Self(id.to_be_bytes()))
    }
}

impl Encode for TokenId {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(&format!("0x{:032x}", u128::from_be_bytes(self.0)))
    }
}
