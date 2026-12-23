use serde::{Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::num::{NonZeroU32, NonZeroU64};
use std::net::Ipv4Addr;
use chrono::NaiveDateTime;
use std::{fs::File, io::BufWriter};
use crate::vg::*;

// unvalidated

/// Collection from outside whose limits are checked after decoding.
#[derive(Serialize)]
pub struct UnvalidatedCollection<T>(pub T);

#[derive(Serialize)]
pub struct UnvalidatedString(pub UnvalidatedCollection<String>);

#[derive(Serialize)]
pub struct UnvalidatedVec<T>(pub UnvalidatedCollection<Vec<T>>);

#[derive(Serialize)]
#[serde(bound = "K: Serialize, V: Serialize")]
pub struct UnvalidatedMap<K, V>(pub UnvalidatedCollection<L1Map<K, V>>);

// bytes

macro_rules! fixed {
    ($($name:ident $size:literal),*) => {$(
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
        pub struct $name(pub [u8; $size]);

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut text = [0; 2 + 2 * $size];
                serialize_raw(&mut text, &self.0, serializer)
            }
        }
    )*};
}
fixed!(Cloid 16, H160 20, Hash 32);

/// 256-bit integer as little-endian 64-bit limbs, written as minimal hexadecimal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

impl Serialize for U256 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut text = [0; 2 + 2 * 32];
        let mut bytes = [0; 32];
        for limb in 0..4 {
            bytes[8 * limb..8 * limb + 8].copy_from_slice(&self.0[3 - limb].to_be_bytes());
        }
        serialize_uint(&mut text, &bytes, serializer)
    }
}

/// Byte string with alloy's layout of four words, pointer and length in words 1 and 2; `shared`
/// only stands in for its fourth word. Like alloy's `Bytes`, it is hexadecimal text in a readable
/// format and raw bytes in MessagePack.
pub struct EvmBytes {
    pub bytes: Vec<u8>,
    pub shared: usize,
}

impl Serialize for EvmBytes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serialize_text(&self.bytes, serializer)
        } else {
            serializer.serialize_bytes(&self.bytes)
        }
    }
}

// hex

/// Writes `0x` and the digits of `bytes` into `out`, returning the text written.
/// With `skip_leading_zero`, a zero high nibble of the first byte is dropped.
pub fn to_hex_raw<'a>(out: &'a mut [u8], bytes: &[u8], skip_leading_zero: bool) -> &'a str {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    out[0] = b'0';
    out[1] = b'x';
    let mut end = 2;
    for (index, byte) in bytes.iter().enumerate() {
        if index != 0 || !skip_leading_zero || byte >> 4 != 0 {
            out[end] = DIGITS[usize::from(byte >> 4)];
            end += 1;
        }
        out[end] = DIGITS[usize::from(byte & 15)];
        end += 1;
    }
    std::str::from_utf8(&out[..end]).expect("hexadecimal digits are ASCII")
}

#[inline(always)]
pub fn serialize_raw<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    impl_serde::serialize::serialize_raw(text, bytes, serializer)
}

/// Writes a big-endian integer without leading zeros.
pub fn serialize_uint<S: Serializer>(
    text: &mut [u8],
    bytes: &[u8],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let bytes = &bytes[zeros..];
    if bytes.is_empty() {
        serializer.serialize_str("0x0")
    } else {
        serializer.serialize_str(to_hex_raw(text, bytes, true))
    }
}

/// const-hex's encoder. The target's release of it compiles to a larger body that is never
/// inlined, so it is kept out of line here.
#[inline(never)]
fn encode<T: AsRef<[u8]>>(bytes: T) -> String {
    const_hex::encode_prefixed(bytes)
}

/// Writes a byte string through an allocated text, as const-hex does.
#[inline]
pub fn serialize_text<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&encode(bytes))
}

// types

pub fn is_default<T: Default + PartialEq>(value: &T) -> bool {
    *value == T::default()
}

/// Number type that is written as its number. The target compiled its serializer apart from the
/// structs that hold it, and a buffered copy shows no wrapper name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Plain<T>(pub T);

impl<T: Serialize> Serialize for Plain<T> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

macro_rules! newtype {
    ($($name:ident $inner:ty),*) => {$(
        #[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
        pub struct $name(pub $inner);
    )*};
}
newtype!(Text String, DecimalString String, Nonce u64, Units u64, TokenIndex u64, Epoch u64, Oid u64, Index u64, ChainId u32, Asset u32, Leverage NonZeroU32,
         Decibps u64, PriorityRate u32, Amount String, AgentName String, EthTxHash Hash);

/// Account address. The target names this wrapper around its 20 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Address(pub H160);

/// Sorted map kept as a ring while small and as a tree when large; written as pairs.
pub enum L1Map<K, V> {
    Ring(VecDeque<(K, V)>),
    Tree(BTreeMap<K, V>),
}

/// One of two iterators over the same items.
pub enum Either<L, R> {
    Left(L),
    Right(R),
}

impl<L: Iterator, R: Iterator<Item = L::Item>> Iterator for Either<L, R> {
    type Item = L::Item;

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Left(left) => left.next(),
            Self::Right(right) => right.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Left(left) => left.size_hint(),
            Self::Right(right) => right.size_hint(),
        }
    }
}

/// Iterator over either representation of a map.
pub struct Rows<I>(I);

impl<I: Iterator> Iterator for Rows<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<Self::Item> {
        self.0.next()
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.0.size_hint()
    }
}

impl<K, V> L1Map<K, V> {
    pub fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        Rows(match self {
            Self::Ring(rows) => Either::Left(rows.iter().map(|(key, value)| (key, value))),
            Self::Tree(rows) => Either::Right(rows.iter()),
        })
    }
}

impl<K: Serialize, V: Serialize> Serialize for L1Map<K, V> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

#[derive(Serialize)]
pub enum Chain {
    Local,
    Sandbox,
    Testnet,
    Mainnet,
}

#[derive(Serialize)]
pub enum Abstraction {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "i")]
    I,
    #[serde(rename = "z")]
    Z,
    #[serde(rename = "u")]
    UnifiedAccount,
    #[serde(rename = "p")]
    PortfolioMargin,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BoleOperation {
    Borrow,
    Supply,
    Repay,
    Withdraw,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GovChoice {
    Yes,
    No,
    Abstain,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GovCategory {
    Accelerated,
    Constitutional,
    Ecosystem,
    Electoral,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AddressEncoding {
    Hex,
    Base58,
}

#[derive(Serialize)]
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub v: u8,
}

#[allow(non_snake_case)]
#[derive(Serialize)]
pub struct ValidatorSignature {
    pub R_bytes: [u8; 32],
    pub s_bytes: [u8; 32],
}

#[derive(Serialize)]
pub struct Cancel {
    pub a: Asset,
    pub o: Oid,
}

#[derive(Serialize)]
pub struct CancelByCloid {
    pub asset: Asset,
    pub cloid: Cloid,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum OrderId {
    Oid(Oid),
    Cloid(Cloid),
}

#[derive(Serialize)]
pub struct ModifyWire {
    pub oid: OrderId,
    pub order: Order,
}

/// Formats a price or size with eight implied decimals, without trailing zeros.
///
/// Generic, so that it is compiled apart from this crate. As a plain function no order, trigger or
/// TWAP serializer equals the target's.
pub fn decimal<T: Into<u64>>(value: T) -> String {
    let value = value.into();
    assert!(value <= i64::MAX as u64, "decimal overflow");
    let text = format!("{}.{:08}", value / 100_000_000, value % 100_000_000);
    text.trim_end_matches('0').trim_end_matches('.').to_owned()
}

#[derive(Clone, Copy, Serialize)]
pub enum Tif {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Tpsl {
    Tp,
    Sl,
}

#[derive(Clone, Serialize)]
#[serde(into = "TriggerWireSerde")]
pub struct Trigger {
    pub is_market: bool,
    pub trigger_px: u64,
    pub tpsl: Tpsl,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TriggerWireSerde {
    pub is_market: bool,
    pub trigger_px: String,
    pub tpsl: Tpsl,
}

impl From<Trigger> for TriggerWireSerde {
    fn from(trigger: Trigger) -> Self {
        let Trigger {
            is_market,
            trigger_px,
            tpsl,
        } = trigger;
        Self {
            is_market,
            trigger_px: decimal(trigger_px),
            tpsl,
        }
    }
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum OrderTypeWire {
    Limit { tif: Tif },
    Trigger(Trigger),
}

#[derive(Clone, Serialize)]
#[serde(into = "OrderWireSerde")]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub limit_px: u64,
    pub sz: u64,
    pub reduce_only: bool,
    pub order_type: OrderTypeWire,
    pub cloid: Option<Cloid>,
}

#[derive(Serialize)]
pub struct OrderWireSerde {
    pub a: AssetWire,
    pub b: bool,
    pub p: String,
    pub s: String,
    pub r: bool,
    pub t: OrderTypeWire,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub c: Option<Cloid>,
}

impl From<Order> for OrderWireSerde {
    fn from(order: Order) -> Self {
        let Order {
            asset,
            is_buy,
            limit_px,
            sz,
            reduce_only,
            order_type,
            cloid,
        } = order;
        Self {
            a: AssetWire(asset),
            b: is_buy,
            p: decimal(limit_px),
            s: decimal(sz),
            r: reduce_only,
            t: order_type,
            c: cloid,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupingSerde {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(PriorityRate),
}

#[derive(Serialize)]
pub struct SubBuilder {
    pub b: User,
    pub s: Decibps,
}

#[derive(Serialize)]
pub struct OrderBuilderInfo {
    pub b: User,
    pub f: Decibps,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub s: Vec<SubBuilder>,
}

#[derive(Clone, Serialize)]
#[serde(into = "TwapWireSerde")]
pub struct Twap {
    pub asset: u32,
    pub is_buy: bool,
    pub sz: u64,
    pub reduce_only: bool,
    pub minutes: u64,
    pub randomize: bool,
}

#[derive(Serialize)]
pub struct TwapWireSerde {
    pub a: u32,
    pub b: bool,
    pub s: String,
    pub r: bool,
    pub m: Index,
    pub t: bool,
}

impl From<Twap> for TwapWireSerde {
    fn from(twap: Twap) -> Self {
        let Twap {
            asset,
            is_buy,
            sz,
            reduce_only,
            minutes,
            randomize,
        } = twap;
        Self {
            a: asset,
            b: is_buy,
            s: decimal(sz),
            r: reduce_only,
            m: Index(minutes),
            t: randomize,
        }
    }
}

#[derive(Serialize)]
pub struct TwapTriggerWire {
    pub p: Text,
    pub a: bool,
}

#[derive(Serialize)]
pub struct TwapDetailsWire {
    pub t: Option<TwapTriggerWire>,
    pub s: Option<Text>,
}

#[derive(Serialize)]
pub enum LiquidateRequest {
    Cross {
        liquidator_to_assets: Option<L1Map<Address, BTreeSet<Asset>>>,
    },
    Isolated {
        asset: Asset,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScalarUpdates {
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

/// One validator of a bridge set, written as `power-validator-signer`.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub struct ValidatorProfile {
    pub power: u64,
    pub validator: Address,
    pub signer: Address,
}

impl Serialize for ValidatorProfile {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut validator_hex = [0u8; 42];
        let mut signer_hex = [0u8; 42];
        let validator = to_hex_raw(&mut validator_hex, &self.validator.0.0, false);
        let signer = to_hex_raw(&mut signer_hex, &self.signer.0.0, false);
        s.serialize_str(&format!("{}-{}-{}", self.power, validator, signer))
    }
}

#[derive(Serialize)]
pub struct ValidatorSet {
    pub profiles: BTreeSet<ValidatorProfile>,
    pub epoch: Epoch,
}

#[derive(Serialize)]
pub enum EthEventKind {
    Deposit,
    InvalidatedWithdrawal,
    RequestedWithdrawal,
    FinalizedWithdrawal,
    FinalizedValidatorSetUpdate,
    RequestedValidatorSetUpdateEvent,
}

#[derive(Serialize)]
pub struct EthEventId {
    pub b: u64,
    pub t: u64,
    pub e: EthEventKind,
    pub i: u64,
    pub h: Hash,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigPayload {
    pub multi_sig_user: Address,
    pub outer_signer: Address,
    pub action: Box<Action>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum RetracementWire {
    Pct(Text),
    Px(Text),
}
#[derive(Serialize)]
pub struct Token(pub u64);

// outcome

/// One value for each side: names of an outcome, or the tokens of a spot pair.
#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct SideMap<T = Text>(pub (T, T));

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeArgs {
    pub quote_token: Index,
    pub name_and_description: (Text, Text),
    pub side_names: SideMap,
}

#[derive(PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeSettlement {
    pub outcome: Index,
    pub settle_fraction: Text,
    pub details: Text,
    pub name_and_description: (Text, Text),
    pub side_names: SideMap,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HintKind {
    DateTime,
    Date,
    String,
    ShortString,
    HlPerp,
    UInt,
    UDecimal,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum UnvalidatedTemplateRole {
    StandaloneOutcome { side_names: SideMap },
    Question,
    QuestionOutcome { parent: Text },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Template {
    pub id: Text,
    pub role: UnvalidatedTemplateRole,
    pub name_and_description: (Text, Text),
    pub keyword_to_hint: UnvalidatedCollection<L1Map<Text, HintKind>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PricedTemplateInstance {
    pub id: Text,
    pub keyword_to_value: UnvalidatedCollection<L1Map<Text, Text>>,
    pub deployer_fee_scale: Text,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum SubDeployerVariant {
    RegisterAndAssociateNamedOutcomeFromTemplate,
    RegisterQuestionFromTemplate,
    RegisterStandaloneOutcomeFromTemplate,
    SettleOutcome,
    SettleQuestion,
}

#[derive(Serialize)]
#[serde(rename = "SetSubDeployerInput")]
pub struct OutcomeSubDeployerInput {
    pub variant: SubDeployerVariant,
    pub user: Address,
    pub allowed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTokensAndQuestion {
    pub quote_token: Index,
    pub question_name_and_description: (Text, Text),
    pub fallback_name_and_description: (Text, Text),
    pub named_outcomes: UnvalidatedCollection<Vec<(Text, Text)>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleQuestion2 {
    pub question: Index,
    pub outcome_settlements: UnvalidatedCollection<BTreeSet<OutcomeSettlement>>,
    pub name_and_description: (Text, Text),
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterTemplateGroup {
    pub question_template: Template,
    pub named_outcome_templates: UnvalidatedCollection<Vec<Template>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum OutcomeDeployOperation {
    RegisterTokensAndStandaloneOutcome(OutcomeArgs),
    RegisterTokensAndQuestion(RegisterTokensAndQuestion),
    SettleOutcome(OutcomeSettlement),
    SettleQuestion2(SettleQuestion2),
    ChangeOutcomeDescription {
        outcome: Index,
        description: Text,
    },
    RegisterAndAssociateNamedOutcome {
        question: Index,
        args: OutcomeArgs,
    },
    ChangeQuestionDescription {
        question: Index,
        description: Text,
    },
    RegisterTemplate(Template),
    RegisterTemplateGroup(RegisterTemplateGroup),
    RegisterStandaloneOutcomeFromTemplate(PricedTemplateInstance),
    RegisterQuestionFromTemplate {
        question_template_instance: PricedTemplateInstance,
        named_outcome_template_instances: UnvalidatedCollection<Vec<TemplateInstance>>,
    },
    RegisterAndAssociateNamedOutcomeFromTemplate {
        question: Index,
        named_outcome_template_instance: TemplateInstance,
    },
    SetSubDeployers(UnvalidatedCollection<Vec<OutcomeSubDeployerInput>>),
}

// validator

#[derive(Serialize)]
pub struct CValidator(pub Address);

#[derive(Serialize)]
pub struct CSigner(pub Address);

#[derive(Serialize)]
pub enum NodeIp {
    Ip(Ipv4Addr),
}

#[derive(Serialize)]
pub struct CValidatorProfile {
    pub node_ip: NodeIp,
    pub name: UnvalidatedString,
    pub description: UnvalidatedString,
    pub delegations_disabled: bool,
    pub commission_bps: u64,
    pub signer: CSigner,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum CValidatorAction {
    Register {
        profile: Unvalidated<CValidatorProfile>,
        unjailed: bool,
        initial_wei: Unvalidated<u64>,
    },
    ChangeProfile {
        node_ip: Option<NodeIp>,
        name: Option<UnvalidatedString>,
        description: Option<UnvalidatedString>,
        unjailed: bool,
        disable_delegations: Option<bool>,
        commission_bps: Option<Unvalidated<u64>>,
        signer: Option<CSigner>,
    },
    Unregister,
}

// deploy

type Coin = Unvalidated<PerpCoin>;
type Decimal = Unvalidated<DecimalString>;
type Prices = UnvalidatedMap<PerpCoin, DecimalString>;






// deploy::hip3_deploy

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hip3SchemaInput {
    pub full_name: UnvalidatedString,
    pub collateral_token: Unvalidated<Token>,
    pub oracle_updater: Option<User>,
    #[serde(skip_serializing_if = "is_default")]
    pub is_star: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: DecimalString,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub only_isolated: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterAssetRequest2 {
    pub coin: UnvalidatedString,
    pub sz_decimals: u8,
    pub oracle_px: DecimalString,
    pub margin_table_id: Unvalidated<MarginTableId>,
    pub margin_mode: MarginMode,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hip3DeployerFee {
    pub scale: DecimalString,
    pub growth_mode: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarSubDeployerVariant {
    ModifyApproval,
    ModifyBackstopLiquidatorApproval,
    SetReduceOnly,
    Cancel,
    CancelAll,
    Order,
    SendAsset,
    SetOracle,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3SubDeployerActionVariant {
    RegisterAsset,
    SetOracle,
    InsertMarginTable,
    SetFeeRecipient,
    HaltTrading,
    SetMarginTableIds,
    SetOpenInterestCaps,
    SetFundingMultipliers,
    SetMarginModes,
    SetDeployerFees,
    SetFundingInterestRates,
    DisableDex,
    SetPerpAnnotation,
    MigrateDexQuoteToken,
    SetFundingClamps,
    Hip3Star(Hip3StarSubDeployerVariant),
}

#[derive(Serialize)]
pub struct SetSubDeployerInput {
    pub variant: Hip3SubDeployerActionVariant,
    pub user: User,
    pub allowed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Hip3StarProxyOperation {
    ModifyApproval(bool),
    ModifyBackstopLiquidatorApproval(bool),
    SetReduceOnly(bool),
    Cancel(CancelAction),
    CancelAll {
        assets: UnvalidatedVec<AssetWire>,
    },
    Order(OrderAction),
    SendAsset {
        destination: User,
        amount: DecimalString,
    },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Hip3StarOperation {
    Proxy(User, Hip3StarProxyOperation),
    SetOracle { oracle_pxs: Prices },
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Hip3DeployAction {
    RegisterAsset {
        max_gas: Option<Unvalidated<u64>>,
        asset_request: RegisterAssetRequest,
        dex: UnvalidatedString,
        schema: Option<Hip3SchemaInput>,
    },
    RegisterAsset2 {
        max_gas: Option<Unvalidated<u64>>,
        asset_request: RegisterAssetRequest2,
        dex: UnvalidatedString,
        schema: Option<Hip3SchemaInput>,
    },
    SetOracle {
        dex: UnvalidatedString,
        oracle_pxs: Prices,
        mark_pxs: UnvalidatedVec<Prices>,
        external_perp_pxs: Prices,
    },
    HaltTrading {
        coin: Coin,
        is_halted: bool,
    },
    InsertMarginTable {
        dex: UnvalidatedString,
        margin_table: RawMarginTable,
    },
    SetFeeRecipient {
        dex: UnvalidatedString,
        fee_recipient: User,
    },
    SetMarginTableIds(L1Map<Text, u32>),
    SetOpenInterestCaps(UnvalidatedVec<(Coin, u64)>),
    SetFundingMultipliers(L1Map<Text, Text>),
    SetFundingInterestRates(L1Map<Text, Text>),
    SetFundingClamps(L1Map<Text, Text>),
    SetSubDeployers {
        dex: UnvalidatedString,
        sub_deployers: UnvalidatedVec<SetSubDeployerInput>,
    },
    SetMarginModes(UnvalidatedVec<(Coin, MarginMode)>),
    SetDeployerFees(UnvalidatedVec<(Coin, Hip3DeployerFee)>),
    DisableDex(UnvalidatedString),
    SetPerpAnnotation {
        coin: Coin,
        category: UnvalidatedString,
        description: UnvalidatedString,
        display_name: Option<UnvalidatedString>,
        keywords: UnvalidatedVec<UnvalidatedString>,
    },
    MigrateDexQuoteToken {
        dex: UnvalidatedString,
        new_dex: UnvalidatedString,
        schema: Hip3SchemaInput,
    },
    Star {
        dex: UnvalidatedString,
        operation: Hip3StarOperation,
    },
}

// deploy::spot_deploy

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenSpec {
    pub name: TokenName,
    pub sz_decimals: u8,
    pub wei_decimals: u8,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UnvalidatedAnnotation {
    pub category: UnvalidatedString,
    pub description: UnvalidatedString,
    pub display_name: Option<UnvalidatedString>,
    pub keywords: UnvalidatedVec<UnvalidatedString>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SpotDeployAction {
    RegisterToken(TokenSpec),
    RegisterToken2 {
        spec: Unvalidated<TokenSpec>,
        max_gas: Unvalidated<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        full_name: Option<UnvalidatedString>,
    },
    UserGenesis {
        token: Unvalidated<Token>,
        user_and_wei: UnvalidatedVec<(User, UnvalidatedString)>,
        existing_token_and_wei: UnvalidatedVec<(Unvalidated<Token>, UnvalidatedString)>,
        #[serde(skip_serializing_if = "Option::is_none")]
        blacklist_users: Option<UnvalidatedVec<(User, bool)>>,
    },
    Genesis {
        token: Unvalidated<Token>,
        max_supply: UnvalidatedString,
        #[serde(skip_serializing_if = "is_default")]
        no_hyperliquidity: bool,
    },
    RegisterSpot {
        tokens: SideMap<Unvalidated<Token>>,
    },
    RegisterHyperliquidity {
        spot: Unvalidated<u64>,
        start_px: Decimal,
        order_sz: Decimal,
        n_orders: Unvalidated<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        n_seeded_levels: Option<Unvalidated<u64>>,
    },
    RequestEvmContract {
        token: Unvalidated<Token>,
        address: Address,
        evm_extra_wei_decimals: i8,
    },
    SetFullName {
        token: Unvalidated<Token>,
        full_name: UnvalidatedString,
    },
    SetTokenAnnotation {
        token: Unvalidated<Token>,
        annotation: UnvalidatedAnnotation,
    },
    SetDeployerTradingFeeShare {
        token: Unvalidated<Token>,
        share: UnvalidatedString,
    },
    SetDeployerLabel {
        label: UnvalidatedString,
    },
    EnableFreezePrivilege {
        token: Unvalidated<Token>,
    },
    FreezeUser {
        token: Unvalidated<Token>,
        user: User,
        freeze: bool,
    },
    RevokeFreezePrivilege {
        token: Unvalidated<Token>,
    },
    EnableQuoteToken {
        token: Unvalidated<Token>,
    },
    DisableQuoteToken {
        token: Unvalidated<Token>,
    },
}

// deploy::finalize_evm_contract

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum FinalizeEvmContractInput {
    Create { nonce: Epoch },
    FirstStorageSlot,
    CustomStorageSlot,
}

#[derive(Serialize)]
pub struct FinalizeEvmContractAction {
    pub token: Index,
    pub input: FinalizeEvmContractInput,
}

// deploy::authorize_aqav2_role

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Aqav2Role {
    Technical,
    Treasury,
}

#[derive(Serialize)]
pub struct AuthorizeAqav2RoleAction {
    pub token: Index,
    pub role: Aqav2Role,
}

// payloads















































































// payloads::approve_agent3

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveAgentAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub agent_address: Address,
    pub agent_name: Option<AgentName>,
    pub nonce: Nonce,
}

// payloads::batch_modify

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BatchModifyAction {
    pub modifies: UnvalidatedCollection<Vec<ModifyWire>>,
    #[serde(skip_serializing_if = "is_default")]
    pub a: bool,
}

// payloads::cancel

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelAction {
    pub cancels: UnvalidatedCollection<Vec<Cancel>>,
    #[serde(skip_serializing_if = "is_default")]
    pub f: bool,
}

// payloads::cancel_by_cloid

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelByCloidAction {
    pub cancels: UnvalidatedCollection<Vec<CancelByCloid>>,
    #[serde(skip_serializing_if = "is_default")]
    pub f: bool,
}

// payloads::create_sub_account

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateSubAccountAction {
    pub name: Text,
}

// payloads::create_vault

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateVaultAction {
    pub name: Text,
    pub description: Text,
    pub initial_usd: Units,
    pub nonce: Nonce,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_usdc_fee: Option<u64>,
}

// payloads::evm_raw_tx

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmRawTxAction {
    pub data: Unvalidated<EvmBytes>,
}

// payloads::force_increase_epoch

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ForceIncreaseEpochAction {
    pub validators_and_signatures: UnvalidatedCollection<L1Map<Hash, Signature>>,
    pub new_active_epoch: Epoch,
    pub nonce: Nonce,
}

// payloads::liquidate

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LiquidateAction {
    pub user: Address,
    pub default_liquidator: Address,
    pub request: LiquidateRequest,
}

// payloads::link_staking_user

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkStakingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub is_finalize: bool,
    pub nonce: Nonce,
}

// payloads::modify

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ModifyAction {
    pub oid: OrderId,
    pub order: Order,
    #[serde(skip_serializing_if = "is_default")]
    pub a: bool,
}

// payloads::net_child_vault_positions

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NetChildVaultPositionsAction {
    pub child_vault_addresses: BTreeSet<Address>,
    pub assets: UnvalidatedCollection<BTreeSet<Asset>>,
}

// payloads::register_referrer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterReferrerAction {
    pub code: Text,
}

// payloads::register_validator

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RegisterValidatorAction {
    pub validator: Hash,
    pub signature: ValidatorSignature,
    pub cold_user: Address,
    pub cold_user_signature: Signature,
    pub nonce: Nonce,
}

// payloads::schedule_cancel

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleCancelAction {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time: Option<Nonce>,
}

// payloads::set_display_name

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetDisplayNameAction {
    pub display_name: Text,
}

// payloads::validator_l1_stream

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1StreamAction {
    pub risk_free_rate: Text,
}

// payloads::validator_l1_status

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1StatusAction {
    pub v: Option<Address>,
}

// payloads::validator_l1_update_reference_oracle

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorL1UpdateReferenceOracleAction {
    pub oracle_pxs: UnvalidatedCollection<L1Map<String, String>>,
    pub external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
    pub scalar_updates: ScalarUpdates,
}

// payloads::set_global

/// Prices of one asset.
#[derive(Serialize)]
pub struct SetGlobalOracleKindMap(pub (Option<DecimalString>, Option<DecimalString>));

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetGlobalAction {
    pub pxs: UnvalidatedCollection<Vec<SetGlobalOracleKindMap>>,
    pub external_perp_pxs: UnvalidatedCollection<L1Map<String, String>>,
    pub usdt_usdc_px: Option<DecimalString>,
    pub native_px: Option<DecimalString>,
}

// payloads::set_referrer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SetReferrerAction {
    pub code: Text,
}

// payloads::spot_send

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SpotSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub token: Text,
    pub amount: Amount,
    pub time: Nonce,
}

// payloads::sign_validator_set_update

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignValidatorSetUpdateAction {
    pub validator_set: ValidatorSet,
    pub signature: Signature,
}

// payloads::sub_account_modify

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountModifyAction {
    pub sub_account_user: Address,
    pub name: Option<Text>,
}

// payloads::sub_account_transfer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountTransferAction {
    pub sub_account_user: Address,
    pub is_deposit: bool,
    pub usd: Units,
}

// payloads::sub_account_spot_transfer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SubAccountSpotTransferAction {
    pub sub_account_user: Address,
    pub is_deposit: bool,
    pub token: Text,
    pub amount: Text,
}

// payloads::token_delegate

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenDelegateAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub validator: Address,
    pub wei: Units,
    pub is_undelegate: bool,
    pub nonce: Nonce,
}

// payloads::twap_cancel

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwapCancelAction {
    pub a: Asset,
    pub t: Units,
}

// payloads::update_isolated_margin

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateIsolatedMarginAction {
    pub asset: Asset,
    pub is_buy: bool,
    pub ntli: Plain<i64>,
}

// payloads::top_up_strict_isolated_margin

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TopUpStrictIsolatedMarginAction {
    pub asset: Asset,
    pub leverage: Text,
}

// payloads::update_user_leverage

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateUserLeverageAction {
    pub asset: Asset,
    pub is_cross: bool,
    pub leverage: Leverage,
}

// payloads::usd_send

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsdSendAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub amount: Text,
    pub time: Nonce,
}

// payloads::validator_sign_withdrawal

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidatorSignWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub usd: Units,
    pub nonce: Nonce,
    pub signature: Signature,
}

// payloads::vault_distribute

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultDistributeAction {
    pub vault_address: Address,
    pub usd: Units,
}

// payloads::vault_modify

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultModifyAction {
    pub vault_address: Address,
    pub allow_deposits: Option<bool>,
    pub always_close_on_withdraw: Option<bool>,
}

// payloads::vault_transfer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultTransferAction {
    pub vault_address: Address,
    pub is_deposit: bool,
    pub usd: Units,
}

// payloads::vote_eth_deposit

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteEthDepositAction {
    pub user: Address,
    pub usd: Units,
    pub eth_id: EthEventId,
}

// payloads::vote_eth_finalized_validator_set_update

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteEthFinalizedValidatorSetUpdateAction {
    pub validator_set: ValidatorSet,
}

// payloads::vote_eth_finalized_withdrawal

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteEthFinalizedWithdrawalAction {
    pub user: Address,
    pub destination: Address,
    pub nonce: Nonce,
    pub usd: Units,
    pub eth_tx_hash: EthTxHash,
}

// payloads::withdraw3

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WithdrawAction3 {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub amount: Text,
    pub time: Nonce,
}

// payloads::gov_propose

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovProposeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub title: Text,
    pub description: Text,
    pub category: GovCategory,
    pub nonce: Nonce,
}

// payloads::gov_vote

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GovVoteAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub id: Hash,
    pub choice: GovChoice,
    pub nonce: Nonce,
}

// payloads::usd_class_transfer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UsdClassTransferAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub amount: Text,
    pub to_perp: bool,
    pub nonce: Nonce,
}

// payloads::multi_sig

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiSigAction {
    pub signature_chain_id: U256,
    pub signatures: UnvalidatedCollection<Vec<Signature>>,
    pub payload: MultiSigPayload,
}

// payloads::convert_to_multi_sig_user

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConvertToMultiSigUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub signers: Text,
    pub nonce: Nonce,
}

// payloads::approve_builder_fee

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApproveBuilderFeeAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub max_fee_rate: Text,
    pub builder: Address,
    pub nonce: Nonce,
}

// payloads::start_fee_trial

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartFeeTrialAction {
    pub perp_add_base_rate: Text,
    pub perp_cross_base_rate: Text,
    pub spot_add_base_rate: Text,
    pub spot_cross_base_rate: Text,
}

// payloads::system_bole

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemBoleAction {
    pub operation: BoleOperation,
    pub token: Nonce,
    pub wei: Option<Nonce>,
}

// payloads::system_spot_send

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSpotSendAction {
    pub destination: Address,
    pub token: Nonce,
    pub wei: Units,
}

// payloads::deployer_send_to_evm_for_frozen_user

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployerSendToEvmForFrozenUserAction {
    pub frozen_user: Address,
    pub token: Nonce,
}

// payloads::system_usd_class_transfer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemUsdClassTransferAction {
    pub ntl: Units,
    pub to_perp: bool,
}

// payloads::cwithdraw

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CWithdrawAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: Nonce,
}

// payloads::cdeposit

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CDepositAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub wei: Units,
    pub nonce: Nonce,
}

// payloads::cuser_modify

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CUserModifyAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub extend_long_term_staking: bool,
    pub nonce: Nonce,
}

// payloads::evm_user_modify

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvmUserModifyAction {
    pub using_big_blocks: Option<bool>,
}

// payloads::reserve_request_weight

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReserveRequestWeightAction {
    pub weight: Units,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<Address>,
}

// payloads::send_asset

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendAssetAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub destination: Text,
    pub source_dex: Text,
    pub destination_dex: Text,
    pub token: Text,
    pub amount: Amount,
    pub from_sub_account: Text,
    pub nonce: Nonce,
}

// payloads::system_approve_builder_fee

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemApproveBuilderFeeAction {
    pub max_fee_rate: Units,
    pub builder: Address,
}

// payloads::system_send_asset

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemSendAssetAction {
    pub destination: Address,
    pub from_sub_account: Option<Address>,
    pub source_dex_or_spot: Option<Index>,
    pub destination_dex_or_spot: Option<Index>,
    pub token: TokenIndex,
    pub wei: Units,
}

// payloads::user_dex_abstraction

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserDexAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: Nonce,
}

// payloads::bole

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BoleAction {
    pub operation: BoleOperation,
    pub token: Nonce,
    pub amount: Option<Text>,
}

// payloads::send_to_evm_with_data

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SendToEvmWithDataAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub token: Text,
    pub amount: Text,
    pub source_dex: Text,
    pub destination_recipient: Text,
    pub address_encoding: AddressEncoding,
    pub destination_chain_id: ChainId,
    pub gas_limit: Units,
    pub data: EvmBytes,
    pub nonce: Nonce,
}

// payloads::user_portfolio_margin

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserPortfolioMarginAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub enabled: bool,
    pub nonce: Nonce,
}

// payloads::user_set_abstraction

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserSetAbstractionAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub user: Address,
    pub abstraction: Abstraction,
    pub nonce: Nonce,
}

// payloads::agent_set_abstraction

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSetAbstractionAction {
    pub abstraction: Abstraction,
}

// payloads::gossip_priority_bid

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GossipPriorityBidAction {
    pub slot_id: Units,
    pub ip: Text,
    pub max_gas: Option<Nonce>,
}

// payloads::agent_send_asset

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSendAssetAction {
    pub destination: Text,
    pub source_dex: Text,
    pub destination_dex: Text,
    pub token: Text,
    pub amount: Amount,
    pub from_sub_account: Text,
    pub nonce: Nonce,
}

// payloads::hip3_liquidator_transfer

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hip3LiquidatorTransferAction {
    pub dex: Text,
    pub ntl: Units,
    pub is_deposit: bool,
}

// payloads::l1_validator_vote_bridge_deposit

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct L1ValidatorVoteBridgeDepositAction {
    pub action: VoteEthDepositAction,
}

// payloads::staking_link_disable_trading_user

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StakingLinkDisableTradingUserAction {
    pub signature_chain_id: U256,
    pub hyperliquid_chain: Chain,
    pub trading_user: Address,
    pub nonce: Nonce,
}

// payloads::vote_l1_hash

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteL1HashAction {
    pub height: Units,
    pub l1_hash: Hash,
    pub signature: Signature,
}

// payloads::vote_abci_digest

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VoteAbciDigestAction {
    pub height: Units,
    pub abci_digest: Hash,
    pub signature: Signature,
}

// payloads::trailing_stop_order

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrailingStopOrderAction {
    pub asset: Asset,
    pub is_buy: bool,
    pub sz: Text,
    pub reduce_only: bool,
    pub retracement: RetracementWire,
    pub activation_px: Option<Text>,
}

// payloads::outcome_deploy

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OutcomeDeployAction {
    pub venue: Text,
    pub operation: OutcomeDeployOperation,
}

// payloads::cdeposit2

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CDepositAction2 {
    pub wei: Units,
}

// payloads::order

#[derive(Serialize)]
pub struct OrderAction {
    pub orders: Vec<Order>,
    pub grouping: GroupingSerde,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub builder: Option<OrderBuilderInfo>,
}

// payloads::twap_order

#[derive(Serialize)]
pub struct TwapOrderAction {
    pub twap: Twap,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<TwapDetailsWire>,
}

// user










// user::user_outcome

#[derive(Serialize)]
pub struct Outcome(pub u64);

#[derive(Serialize)]
pub struct Question(pub u64);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum UserOutcomeAction {
    SplitOutcome {
        outcome: Unvalidated<Outcome>,
        amount: Unvalidated<DecimalString>,
    },
    MergeOutcome {
        outcome: Unvalidated<Outcome>,
        amount: Option<Unvalidated<DecimalString>>,
    },
    MergeQuestion {
        question: Unvalidated<Question>,
        amount: Option<Unvalidated<DecimalString>>,
    },
    NegateOutcome {
        question: Unvalidated<Question>,
        outcome: Unvalidated<Outcome>,
        amount: Unvalidated<DecimalString>,
    },
}

// user::c_signer

#[derive(Serialize)]
#[serde(rename = "CSigner")]
pub struct JailSigner(pub Address);
#[derive(Serialize)]
pub struct Time(pub NaiveDateTime);

#[derive(Serialize)]
pub enum CSignerAction {
    #[serde(rename = "unjailSelf")]
    UnjailSelf,
    #[serde(rename = "jailSelf")]
    JailSelf,
    #[serde(rename = "voteJail")]
    VoteJail { signer: JailSigner, jail_until: Time },
}

// user::activate_outcome_deployer

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum ActivateOutcomeDeployerAction {
    Activate { venue_name: UnvalidatedString },
    Deactivate,
}

// user::spot_user

#[derive(Serialize)]
#[serde(rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum SpotUserAction {
    ToggleSpotDusting { opt_out: bool },
}

// user::testnet_reassess_fees

#[derive(Serialize)]
pub struct TestnetReassessFeesAction {}

// user::noop

#[derive(Serialize)]
pub struct NoopAction;

// user::claim_rewards

#[derive(Serialize)]
pub struct ClaimRewardsAction;

// user::agent_enable_dex_abstraction

#[derive(Serialize)]
pub struct AgentEnableDexAbstractionAction;

// lib


#[derive(Serialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum Action {
    Noop(NoopAction),
    #[serde(rename = "approveAgent")]
    ApproveAgent3(ApproveAgentAction3),
    BatchModify(BatchModifyAction),
    Cancel(CancelAction),
    CancelByCloid(CancelByCloidAction),
    ClaimRewards(ClaimRewardsAction),
    CreateSubAccount(CreateSubAccountAction),
    CreateVault(CreateVaultAction),
    EvmRawTx(EvmRawTxAction),
    #[serde(rename = "ForceIncreaseEpochAction")]
    ForceIncreaseEpoch(ForceIncreaseEpochAction),
    Liquidate(LiquidateAction),
    LinkStakingUser(LinkStakingUserAction),
    Modify(ModifyAction),
    #[serde(rename = "NetChildVaultPositionsAction")]
    NetChildVaultPositions(NetChildVaultPositionsAction),
    Order(OrderAction),
    RegisterReferrer(RegisterReferrerAction),
    #[serde(rename = "RegisterValidatorAction")]
    RegisterValidator(RegisterValidatorAction),
    #[serde(rename = "CValidatorAction")]
    CValidator(CValidatorAction),
    ScheduleCancel(ScheduleCancelAction),
    SetDisplayName(SetDisplayNameAction),
    #[serde(rename = "VoteGlobalAction")]
    VoteGlobal(VoteGlobalAction),
    ValidatorL1Vote(ValidatorL1VoteAction),
    ValidatorL1Stream(ValidatorL1StreamAction),
    ValidatorL1Status(ValidatorL1StatusAction),
    ValidatorL1UpdateReferenceOracle(ValidatorL1UpdateReferenceOracleAction),
    #[serde(rename = "SetGlobalAction")]
    SetGlobal(SetGlobalAction),
    SetReferrer(SetReferrerAction),
    SpotDeploy(SpotDeployAction),
    SpotUser(SpotUserAction),
    SpotSend(SpotSendAction),
    #[serde(rename = "SignValidatorSetUpdateAction")]
    SignValidatorSetUpdate(SignValidatorSetUpdateAction),
    SubAccountModify(SubAccountModifyAction),
    SubAccountTransfer(SubAccountTransferAction),
    SubAccountSpotTransfer(SubAccountSpotTransferAction),
    TokenDelegate(TokenDelegateAction),
    TwapCancel(TwapCancelAction),
    TwapOrder(TwapOrderAction),
    UpdateIsolatedMargin(UpdateIsolatedMarginAction),
    #[serde(rename = "topUpIsolatedOnlyMargin")]
    TopUpStrictIsolatedMargin(TopUpStrictIsolatedMarginAction),
    #[serde(rename = "updateLeverage")]
    UpdateUserLeverage(UpdateUserLeverageAction),
    UsdSend(UsdSendAction),
    #[serde(rename = "ValidatorSignWithdrawalAction")]
    ValidatorSignWithdrawal(ValidatorSignWithdrawalAction),
    VaultDistribute(VaultDistributeAction),
    VaultModify(VaultModifyAction),
    VaultTransfer(VaultTransferAction),
    #[serde(rename = "VoteEthDepositAction")]
    VoteEthDeposit(VoteEthDepositAction),
    #[serde(rename = "VoteEthFinalizedValidatorSetUpdateAction")]
    VoteEthFinalizedValidatorSetUpdate(VoteEthFinalizedValidatorSetUpdateAction),
    #[serde(rename = "VoteEthFinalizedWithdrawalAction")]
    VoteEthFinalizedWithdrawal(VoteEthFinalizedWithdrawalAction),
    Withdraw3(WithdrawAction3),
    GovPropose(GovProposeAction),
    GovVote(GovVoteAction),
    UsdClassTransfer(UsdClassTransferAction),
    MultiSig(MultiSigAction),
    ConvertToMultiSigUser(ConvertToMultiSigUserAction),
    ApproveBuilderFee(ApproveBuilderFeeAction),
    StartFeeTrial(StartFeeTrialAction),
    #[serde(rename = "SystemBoleAction")]
    SystemBole(SystemBoleAction),
    #[serde(rename = "SystemSpotSendAction")]
    SystemSpotSend(SystemSpotSendAction),
    DeployerSendToEvmForFrozenUser(DeployerSendToEvmForFrozenUserAction),
    #[serde(rename = "SystemUsdClassTransferAction")]
    SystemUsdClassTransfer(SystemUsdClassTransferAction),
    #[serde(rename = "CSignerAction")]
    CSigner(CSignerAction),
    CWithdraw(CWithdrawAction),
    CDeposit(CDepositAction),
    CUserModify(CUserModifyAction),
    ReassessFees(TestnetReassessFeesAction),
    EvmUserModify(EvmUserModifyAction),
    ReserveRequestWeight(ReserveRequestWeightAction),
    FinalizeEvmContract(FinalizeEvmContractAction),
    #[serde(rename = "perpDeploy")]
    Hip3Deploy(Hip3DeployAction),
    SendAsset(SendAssetAction),
    #[serde(rename = "SystemApproveBuilderFeeAction")]
    SystemApproveBuilderFee(SystemApproveBuilderFeeAction),
    #[serde(rename = "SystemSendAssetAction")]
    SystemSendAsset(SystemSendAssetAction),
    AgentEnableDexAbstraction(AgentEnableDexAbstractionAction),
    UserDexAbstraction(UserDexAbstractionAction),
    #[serde(rename = "borrowLend")]
    Bole(BoleAction),
    SendToEvmWithData(SendToEvmWithDataAction),
    UserPortfolioMargin(UserPortfolioMarginAction),
    UserSetAbstraction(UserSetAbstractionAction),
    AgentSetAbstraction(AgentSetAbstractionAction),
    UserOutcome(UserOutcomeAction),
    GossipPriorityBid(GossipPriorityBidAction),
    AgentSendAsset(AgentSendAssetAction),
    Hip3LiquidatorTransfer(Hip3LiquidatorTransferAction),
    L1ValidatorVoteBridgeDeposit(L1ValidatorVoteBridgeDepositAction),
    AuthorizeAqav2Role(AuthorizeAqav2RoleAction),
    StakingLinkDisableTradingUser(StakingLinkDisableTradingUserAction),
    VoteL1Hash(VoteL1HashAction),
    VoteAbciDigest(VoteAbciDigestAction),
    ActivateOutcomeDeployer(ActivateOutcomeDeployerAction),
    #[serde(rename = "trailingStop")]
    TrailingStopOrder(TrailingStopOrderAction),
    OutcomeDeploy(OutcomeDeployAction),
    CDeposit2(CDepositAction2),
}

/// Maps with integer keys, which JSON writes as strings.
pub type Keyed = (
    BTreeMap<Asset, ChainId>,
    BTreeMap<Nonce, Index>,
    BTreeMap<AssetWire, Leverage>,
    BTreeMap<Quantity, MarginTableId>,
);

/// Nonces in order.
pub fn nonces(maps: &Keyed) -> Vec<u64> {
    maps.1.keys().map(|nonce| nonce.0).collect()
}

/// Compact JSON of two maps with integer keys, in memory and in a file.
pub fn keyed_to_json(maps: &Keyed, file: File) -> serde_json::Result<Vec<u8>> {
    serde_json::to_writer(BufWriter::new(file), maps)?;
    serde_json::to_vec(maps)
}

/// Compact JSON. The target's library crate holds such a writer: the `#[inline(never)]`
/// generics it needs for buffered values are shared with the other copies.
pub fn to_json(action: &Action) -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(action)
}

// Types of other actions too

#[cfg(feature = "text-in-unit")]
#[derive(Serialize)]
pub struct L1VoteText(pub String);

#[derive(Serialize)]
pub struct MarginTableId(pub u32);

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub enum MarginMode {
    Normal,
    NoCross,
    StrictIsolated,
}

#[derive(Serialize)]
pub enum Hip3BackstopLiquidatorMode {
    #[serde(rename = "e")]
    E,
    #[serde(rename = "x")]
    X,
    #[serde(rename = "d")]
    D,
}

#[derive(Serialize)]
pub struct RateCurve {
    pub min_rate: Text,
    pub max_rate: Text,
    pub kink_rate: Text,
    pub kink_utilization: Text,
}

#[cfg(feature = "enum-in-unit")]
type Count = Option<Unvalidated<u64>>;
#[cfg(feature = "enum-in-unit")]
type Duration = Unvalidated<DurationString>;
#[cfg(feature = "enum-in-unit")]
include!("vote_enum.rs");

macro_rules! steps {
    ($w:ident 0) => { for i in 0..16 { $w[i] = $w[i].wrapping_mul($w[(i + 7) & 15] | 1).rotate_left(i as u32) ^ $w[(i + 3) & 15]; } };
    ($w:ident 1) => { steps!($w 0); steps!($w 0); steps!($w 0); steps!($w 0); };
    ($w:ident 2) => { steps!($w 1); steps!($w 1); steps!($w 1); steps!($w 1); };
    ($w:ident 3) => { steps!($w 2); steps!($w 2); steps!($w 2); steps!($w 2); };
}
/// Filler. It only gives this module the weight of a large codegen unit.
#[inline(never)]
pub fn filler<T: Default + Into<u64>, const K: u64>(w: &mut [u64; 16]) { w[0] ^= T::default().into() + K; steps!(w 3); }
pub fn fillers<T: Default + Into<u64>>() -> [fn(&mut [u64; 16]); 150] {
    macro_rules! list { ($($k:literal)*) => { [$(filler::<T, $k>),*] } }
    list!(0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29
          30 31 32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59
          60 61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89
          90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113 114 115 116 117 118 119
          120 121 122 123 124 125 126 127 128 129 130 131 132 133 134 135 136 137 138 139 140 141 142 143 144 145 146 147 148 149)
}

