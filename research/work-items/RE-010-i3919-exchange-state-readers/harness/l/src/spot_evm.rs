//! SpotMeta, SpotClearinghouse, Aqav2TokenInfo, Aqav2DayHistory, L1ToEvmErc20Transfer,
//! SendToEvmData, EvmEscrowCounter, Log/LogData, and ReceiptWire MessagePack decoders (Wave 13).
use super::*;
use std::collections::BTreeSet;
use std::fmt;
use serde::de::{self, Deserializer, Visitor};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct AlloyFixedBytes<const N: usize>(pub [u8; N]);
impl<const N: usize> Default for AlloyFixedBytes<N> { fn default() -> Self { Self([0u8; N]) } }

pub type AlloyAddress = AlloyFixedBytes<20>;
pub type AlloyB256 = AlloyFixedBytes<32>;

impl<'de, const N: usize> Deserialize<'de> for AlloyFixedBytes<N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FixedVisitor<const N: usize>;
        impl<'de, const N: usize> Visitor<'de> for FixedVisitor<N> {
            type Value = AlloyFixedBytes<N>;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "{} bytes, represented as a hex string of length {}, an array of u8, or raw bytes", N, N * 2)
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                let arr: [u8; N] = v.try_into().map_err(de::Error::custom)?;
                Ok(AlloyFixedBytes(arr))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let len_error = |i| de::Error::invalid_length(i, &format!("exactly {N} bytes").as_str());
                let mut bytes = [0u8; N];
                for (i, byte) in bytes.iter_mut().enumerate() {
                    *byte = seq.next_element()?.ok_or_else(|| len_error(i))?;
                }
                if let Ok(Some(_)) = seq.next_element::<u8>() {
                    return Err(len_error(N + 1));
                }
                Ok(AlloyFixedBytes(bytes))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let s = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(v);
                if s.len() != N * 2 { return Err(de::Error::custom("invalid hex length")); }
                let mut out = [0u8; N];
                for i in 0..N {
                    out[i] = u8::from_str_radix(&s[2*i..2*i+2], 16).map_err(de::Error::custom)?;
                }
                Ok(AlloyFixedBytes(out))
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(FixedVisitor::<N>)
        } else {
            deserializer.deserialize_bytes(FixedVisitor::<N>)
        }
    }
}

#[derive(Clone, Default)]
pub struct AlloyBytes(pub bytes::Bytes);

impl<'de> Deserialize<'de> for AlloyBytes {
    #[inline]
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct BytesVisitor;
        impl<'de> Visitor<'de> for BytesVisitor {
            type Value = AlloyBytes;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a variable number of bytes represented as a hex string, an array of u8, or raw bytes")
            }
            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(AlloyBytes(bytes::Bytes::from(v.to_vec())))
            }
            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(AlloyBytes(bytes::Bytes::from(v)))
            }
            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut bytes = Vec::with_capacity(seq.size_hint().unwrap_or(0));
                while let Some(byte) = seq.next_element()? {
                    bytes.push(byte);
                }
                Ok(AlloyBytes(bytes::Bytes::from(bytes)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                let s = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")).unwrap_or(v);
                if s.len() % 2 != 0 { return Err(de::Error::invalid_value(de::Unexpected::Str(v), &"a valid hex string")); }
                let mut out = Vec::with_capacity(s.len() / 2);
                for i in 0..s.len()/2 {
                    let b = u8::from_str_radix(&s[2*i..2*i+2], 16)
                        .map_err(|_| de::Error::invalid_value(de::Unexpected::Str(v), &"a valid hex string"))?;
                    out.push(b);
                }
                Ok(AlloyBytes(bytes::Bytes::from(out)))
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(BytesVisitor)
        } else {
            deserializer.deserialize_byte_buf(BytesVisitor)
        }
    }
}

#[derive(Clone, Copy, Default)]
pub struct AlloyU256(pub [u64; 4]);

impl<'de> Deserialize<'de> for AlloyU256 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct HrVisitor;
        impl Visitor<'_> for HrVisitor {
            type Value = AlloyU256;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "a {} byte hex string", 32)
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                Ok(AlloyU256([v, 0, 0, 0]))
            }
            fn visit_u128<E: de::Error>(self, v: u128) -> Result<Self::Value, E> {
                Ok(AlloyU256([v as u64, (v >> 64) as u64, 0, 0]))
            }
            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value == "0x0" { return Ok(AlloyU256([0; 4])); }
                let s = value.strip_prefix("0x").unwrap_or(value);
                if s.len() > 64 { return Err(de::Error::invalid_value(de::Unexpected::Str(value), &self)); }
                let mut out = [0u64; 4];
                for c in s.bytes() {
                    let d = match c {
                        b'0'..=b'9' => (c - b'0') as u64,
                        b'a'..=b'f' => (c - b'a' + 10) as u64,
                        b'A'..=b'F' => (c - b'A' + 10) as u64,
                        _ => return Err(de::Error::invalid_value(de::Unexpected::Str(value), &self)),
                    };
                    let mut carry = d;
                    for limb in &mut out {
                        let next = (*limb >> 60) & 0xf;
                        *limb = (*limb << 4) | carry;
                        carry = next;
                    }
                }
                Ok(AlloyU256(out))
            }
        }
        struct ByteVisitor;
        impl Visitor<'_> for ByteVisitor {
            type Value = AlloyU256;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(formatter, "256 bits of binary data in big endian order")
            }
            fn visit_bytes<E: de::Error>(self, value: &[u8]) -> Result<Self::Value, E> {
                if value.len() != 32 {
                    return Err(de::Error::invalid_length(value.len(), &self));
                }
                let mut out = [0u64; 4];
                for i in 0..4 {
                    out[3 - i] = u64::from_be_bytes(value[8 * i..8 * i + 8].try_into().unwrap());
                }
                Ok(AlloyU256(out))
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_any(HrVisitor)
        } else {
            deserializer.deserialize_bytes(ByteVisitor)
        }
    }
}

#[derive(De)]
pub struct LogData {
    pub topics: Vec<AlloyB256>,
    pub data: AlloyBytes,
}

pub struct AlloyLog<T = LogData> {
    pub address: AlloyAddress,
    pub data: T,
}

#[derive(De)]
#[serde(rename = "Log")]
struct LogFlattenDeserializer<T> {
    address: AlloyAddress,
    #[serde(flatten)]
    data: T,
}

#[derive(De)]
#[serde(rename = "Log")]
struct LogUnflattenDeserializer<T> {
    address: AlloyAddress,
    data: T,
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for AlloyLog<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let LogFlattenDeserializer { address, data } = Deserialize::deserialize(deserializer)?;
            Ok(Self { address, data })
        } else {
            let LogUnflattenDeserializer { address, data } = Deserialize::deserialize(deserializer)?;
            Ok(Self { address, data })
        }
    }
}

#[derive(De, Clone, Copy)]
pub enum TxTypeWire {
    Legacy,
    Eip2930,
    Eip1559,
    Eip4844,
    Eip7702,
}

#[derive(De)]
pub struct ReceiptWire {
    pub tx_type: TxTypeWire,
    pub success: bool,
    pub cumulative_gas_used: u64,
    pub logs: Vec<AlloyLog<LogData>>,
}

#[derive(De, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenId(pub H128);

#[derive(De)]
pub struct TokenInfos(pub Vec<trackers::TokenInfo>);

#[derive(De, Clone, Copy, PartialEq, Eq)]
pub enum QuoteTokenStatus {
    Enabled,
    Disabled,
}

#[derive(De)]
pub struct Aqav2DayHistory {
    pub s: Wei,
    pub r: f64,
    pub i: Wei,
    pub a: bool,
}

#[derive(De)]
pub struct Aqav2TokenInfo {
    pub tes: User,
    pub trs: User,
    pub tea: AlloyAddress,
    pub erc: AlloyAddress,
    #[serde(default)]
    pub ie: bool,
    pub wo: L1Map<exch::Date, Wei>,
    #[serde(default)]
    pub ts: Wei,
    #[serde(default)]
    pub h: L1Map<exch::Date, Aqav2DayHistory>,
}

#[derive(De, Clone, Copy)]
pub struct DestinationChainId(pub u32);

#[derive(De)]
pub struct SendToEvmData {
    pub destination_recipient: AlloyB256,
    pub destination_chain_id: DestinationChainId,
    pub gas_limit: u64,
    pub nonce: Nonce,
    pub data: AlloyBytes,
}

#[derive(De)]
pub struct L1ToEvmErc20Transfer {
    pub token: Token,
    pub system_address: AlloyAddress,
    pub contract: AlloyAddress,
    pub wei: AlloyU256,
    pub user: AlloyAddress,
    #[serde(default)]
    pub send_to_evm_data: Option<SendToEvmData>,
}

#[derive(De, Default)]
pub struct EvmEscrowCounter {
    #[serde(default)]
    pub n: u64,
    #[serde(default)]
    pub t: Time,
}

#[derive(De)]
pub struct SpotMeta {
    pub spot_infos: Vec<trackers::SpotInfo>,
    pub token_infos: TokenInfos,
    pub token_id_to_token: L1Map<TokenId, Token>,
    pub canonical_tokens2: Vec<Token>,
    pub allow_duplicate_token_names: bool,
    pub token_to_approx_usdc_pxs: L1Map<Token, UsdcPx>,
    pub liquid_base_tokens: BTreeSet<Token>,
    pub token_name_to_canonical_deployer: L1Map<trackers::TokenName, User>,
    pub token_to_first_time_enabled_as_quote: L1Map<Token, Time>,
    pub liquid_quote_tokens: BTreeSet<Token>,
    pub quote_token_to_status: L1Map<Token, QuoteTokenStatus>,
    pub outr: oracle_hip3::OutcomeTracker,
    #[serde(default)]
    pub ta2: L1Map<Token, Aqav2TokenInfo>,
    #[serde(default)]
    pub dtl: exch::SeqMap<User, String>,
}

#[derive(De)]
pub struct SpotClearinghouse {
    pub meta: SpotMeta,
    pub user_states: exch::SeqMap<User, book::SpotUserState>,
    #[serde(default)]
    pub daily_exchange_scaled_and_raw_vlms: book::DailyScaledVlms,
    pub token_to_genesis: L1Map<Token, exch::TokenGenesis>,
    pub token_to_max_supply: L1Map<Token, Wei>,
    pub token_fees_collected: L1Map<Token, Wei>,
    #[serde(default)]
    pub native_token: Option<Token>,
    pub spot_dusting_opted_out_users: BTreeSet<User>,
    pub evm_transfer_escrows: L1Map<User, L1Map<Token, Wei>>,
    #[serde(default)]
    pub eec: EvmEscrowCounter,
    #[serde(default)]
    pub eebl: Option<votes::EvmEscrowLimits>,
    pub token_to_pending_evm_contract: L1Map<Token, small::EvmContract>,
    #[serde(default)]
    pub pmr: L1Map<User, BTreeSet<Token>>,
    #[serde(default)]
    pub soh: oracle_hip3::SettledOutcomeHistory,
}

fn both<'a, T: Deserialize<'a>>(b: &'a [u8]) {
    use_it::<T>(b);
    use_it::<Option<T>>(b);
}

pub fn run(b: &[u8]) {
    both::<TokenId>(b);
    both::<TokenInfos>(b);
    both::<QuoteTokenStatus>(b);
    both::<Aqav2DayHistory>(b);
    both::<Aqav2TokenInfo>(b);
    both::<SendToEvmData>(b);
    both::<L1ToEvmErc20Transfer>(b);
    both::<EvmEscrowCounter>(b);
    both::<LogData>(b);
    both::<AlloyLog<LogData>>(b);
    both::<ReceiptWire>(b);
    both::<SpotMeta>(b);
    both::<SpotClearinghouse>(b);
}

#[inline(never)]
#[cfg(any(feature = "walk", not(feature = "plain")))]
pub fn walks() {
    super::WalkIt::go(std::hint::black_box(<L1Map<exch::Date, Wei>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<exch::Date, Aqav2DayHistory>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<TokenId, Token>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, UsdcPx>>::default()));
    super::WalkIt::go(std::hint::black_box(<BTreeSet<Token>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<trackers::TokenName, User>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, Time>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, QuoteTokenStatus>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, Aqav2TokenInfo>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, exch::TokenGenesis>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, Wei>>::default()));
    super::WalkIt::go(std::hint::black_box(<BTreeSet<User>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, L1Map<Token, Wei>>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<Token, small::EvmContract>>::default()));
    super::WalkIt::go(std::hint::black_box(<L1Map<User, BTreeSet<Token>>>::default()));
}
