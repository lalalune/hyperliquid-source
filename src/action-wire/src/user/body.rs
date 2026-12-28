//! Body of a signed action on the client block wire: one selector byte, then
//! MessagePack, the compact order form or the packed MultiSig record.
//! #115: selector 0x38d96c0, order 0x36ac420 with row 0x3be5340, MultiSig
//! 0x3c262a0 with record reader 0x31fe860. Order writer: 0x37b97a0, row 0x3be5030.
//! See RE-010-i3912-signed-action-body-forms for the vectors.
mod sorted;
mod votes;

use super::{
    named::{self, DecodedMultiSig, NamedAction, Reader},
    orders::{
        Builder, BuilderShare, Grouping, Order, OrderAction, OrderType, Quantity, TimeInForce,
        TriggerKind,
    },
    ContainerMode, DataMode, L1Action, MultiSigEnvelope, MultiSigPayload,
};
use crate::Address;
use std::borrow::Cow;

// Both forms of a vote come from the same reader, including the child
// of a MessagePack MultiSig. A second MultiSig is not permitted here.
fn rewrite(bytes: &[u8], mode: ContainerMode, allow_multi: bool) -> Option<Vec<u8>> {
    let mut r = Reader::body(bytes, None);
    let (variant, fields) = r.header()?;
    match variant.index {
        17 | 27 | 60 | 68 if fields == 1 && r.mode == ContainerMode::Map => {
            // Buffered variants use the Serde ordinals. In particular,
            // enableFreezePrivilege precedes freezeUser on the wire.
            let names: &[&str] = match variant.index {
                17 => &["register", "changeProfile", "unregister"],
                27 => &[
                    "registerToken",
                    "registerToken2",
                    "userGenesis",
                    "genesis",
                    "registerSpot",
                    "registerHyperliquidity",
                    "requestEvmContract",
                    "setFullName",
                    "setTokenAnnotation",
                    "setDeployerTradingFeeShare",
                    "setDeployerLabel",
                    "enableFreezePrivilege",
                    "freezeUser",
                    "revokeFreezePrivilege",
                    "enableQuoteToken",
                    "disableQuoteToken",
                ],
                68 => &[
                    "registerAsset",
                    "registerAsset2",
                    "setOracle",
                    "haltTrading",
                    "insertMarginTable",
                    "setFeeRecipient",
                    "setMarginTableIds",
                    "setOpenInterestCaps",
                    "setFundingMultipliers",
                    "setFundingInterestRates",
                    "setFundingClamps",
                    "setSubDeployers",
                    "setMarginModes",
                    "setDeployerFees",
                    "disableDex",
                    "setPerpAnnotation",
                    "migrateDexQuoteToken",
                    "star",
                ],
                _ => &["unjailSelf", "jailSelf", "voteJail"],
            };
            let mut input = Pack(r.remaining());
            let index = input.buffered_key(names)?;
            let key = names[index];
            match key {
                "changeProfile" => return input.change_profile(mode),
                "registerAsset" | "registerAsset2" => return input.register_asset(index, mode),
                _ if variant.index == 68 && matches!(index, 6..=10 | 12 | 13) => {
                    return input.deploy_map(index, mode);
                }
                _ => {}
            }
            if matches!(r.peek()?, 0xa0..=0xbf) {
                return named::rewrite(bytes, mode, DataMode::Binary, &mut [], false);
            }
            let prefix = &bytes[..bytes.len() - r.remaining().len()];
            let canonical = [prefix, &[0xa0 | key.len() as u8], key.as_bytes(), input.0].concat();
            named::rewrite(&canonical, mode, DataMode::Binary, &mut [], false)
        }
        20 if fields == 1 && r.mode == ContainerMode::Map => {
            votes::read(bytes, &mut r)?.encode(mode).ok()
        }
        20 => None,
        21 if fields == 1 && r.mode == ContainerMode::Map => {
            let mut input = Pack(r.remaining());
            if input.buffered_key(&["D", "Q", "C", "P", "G", "O", "E"])? == 6 {
                input.rebalance(mode)
            } else {
                named::rewrite(bytes, mode, DataMode::Binary, &mut [], false)
            }
        }
        28 if fields == 1 && r.mode == ContainerMode::Map => {
            let mut input = Pack(r.remaining());
            input.buffered_key(&["toggleSpotDusting"])?;
            let [flag] = input.buffered_fields(&["optOut"])?;
            super::nested::NestedAction::SpotUserToggleDusting {
                opt_out: value(flag?)?,
            }
            .encode(mode)
            .ok()
        }
        91 if fields == 1 => {
            let mut input = Pack(r.remaining());
            if r.mode == ContainerMode::Map {
                input.buffered_key(&["wei"])?;
            }
            L1Action::CDeposit2 {
                wei: input.unsigned()?,
            }
            .encode(mode)
            .ok()
        }
        65 => {
            // #115 defaults the missing map field to None. An array
            // must include the slot, even when its value is nil.
            let mut input = Pack(r.remaining());
            let using_big_blocks = match (r.mode, fields) {
                (ContainerMode::Map, 0) if r.done() => None,
                (ContainerMode::Map, 1) => {
                    input.buffered_key(&["usingBigBlocks"])?;
                    value(input.0)?
                }
                (ContainerMode::Array, 1) => value(input.0)?,
                _ => return None,
            };
            L1Action::EvmUserModify { using_big_blocks }
                .encode(mode)
                .ok()
        }
        52 if allow_multi => {
            let multi = DecodedMultiSig::decode(bytes)?;
            let child = rewrite(multi.action, mode, false)?;
            multi.wrapper(&child).encode().ok()
        }
        _ => named::rewrite(bytes, mode, DataMode::Binary, &mut [], false),
    }
}

const MAX_PRIORITY: u32 = 100_000_000;

/// Rejections of 0x38d96c0 and its two compact readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyError {
    /// No selector byte.
    Empty,
    Selector(u8),
    /// The MessagePack reader failed. Its message is not modeled.
    MessagePack,
    /// One byte was needed and the input ended.
    MissingByte,
    /// A longer field was needed and the input ended.
    Truncated,
    Priority,
    BuilderKind,
    Price,
    Size,
    OrderType(u8),
    /// A MultiSig action where the caller does not permit one.
    MultiSigNotPermitted,
}

impl BodyError {
    pub const fn tag(&self) -> u16 {
        match self {
            Self::Empty => 0x8b,
            Self::Selector(_) => 0xb2,
            Self::MessagePack => 0xc0,
            Self::MissingByte => 0x82,
            Self::Truncated => 0x83,
            Self::Priority => 0xb5,
            Self::BuilderKind => 0xb1,
            Self::Price => 0x69,
            Self::Size => 0x6a,
            Self::OrderType(_) => 0x88,
            Self::MultiSigNotPermitted => 0x121,
        }
    }
}

/// Rejections of the order writer 0x37b97a0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderBodyError {
    Priority,
    TooManyShares,
}

impl OrderBodyError {
    pub const fn tag(self) -> u16 {
        match self {
            Self::Priority => 0xb6,
            Self::TooManyShares => 0x13d,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignedBody<'a> {
    /// One framed MessagePack action. Bytes after it are not part of the body.
    MessagePack(Cow<'a, [u8]>),
    Order(OrderAction<'static>),
    MultiSig(MultiSigRecord<'a>),
}

/// The five fields that #115 names `MultiSigVecData`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSigRecord<'a> {
    pub signature_chain_id_le: [u8; 32],
    pub signatures: Vec<[u8; 65]>,
    pub payload: MultiSigPayload,
    /// `inner_custom_vec`, a complete body of its own. Never a MultiSig.
    pub action: Box<SignedBody<'a>>,
}

impl<'a> SignedBody<'a> {
    /// `permit_multi_sig` is set by the signed action reader 0x38d8420 and
    /// clear for the body inside a MultiSig record.
    pub fn decode(bytes: &'a [u8], permit_multi_sig: bool) -> Result<Self, BodyError> {
        let (&selector, rest) = bytes.split_first().ok_or(BodyError::Empty)?;
        Self::decode_form(selector, rest, permit_multi_sig)
    }

    /// `decode` for a selector byte that the caller has already split off.
    pub fn decode_form(
        selector: u8,
        rest: &'a [u8],
        permit_multi_sig: bool,
    ) -> Result<Self, BodyError> {
        match selector {
            0 => {
                let (action, multi_sig) = framed(rest).ok_or(BodyError::MessagePack)?;
                if multi_sig && !permit_multi_sig {
                    return Err(BodyError::MultiSigNotPermitted);
                }
                Ok(Self::MessagePack(Cow::Borrowed(action)))
            }
            1 => decode_order(rest).map(Self::Order),
            // The flag is tested before the record is read.
            2 if !permit_multi_sig => Err(BodyError::MultiSigNotPermitted),
            2 => MultiSigRecord::decode(rest).map(Self::MultiSig),
            _ => Err(BodyError::Selector(selector)),
        }
    }

    /// The body that 0x36c5720 writes for one MessagePack action: an order in
    /// the compact form, a MultiSig as a packed record around the body of its
    /// own action, and every other action as a MessagePack array.
    pub fn write(action: &[u8]) -> Option<Vec<u8>> {
        if let Some(OrderAction::Order {
            orders,
            grouping,
            builder,
        }) = OrderAction::decode(action)
        {
            return encode_order(&orders, grouping, builder.as_ref()).ok();
        }
        let (selector, body) = if let Some(multi) = DecodedMultiSig::decode(action) {
            let record = MultiSigEnvelope {
                signature_chain_id_le: multi.signature_chain_id_le,
                signatures: &multi.signatures,
                payload: multi.payload,
                msgpack_action: &Self::write(multi.action)?,
            };
            (2, record.record().ok()?)
        } else {
            let mode = ContainerMode::Array;
            (0, rewrite(action, mode, false)?)
        };
        let mut out = vec![selector];
        out.extend(body);
        Some(out)
    }

    /// The named MessagePack action that #115 hashes for this body (0x2bce570).
    /// `None` for a MessagePack action that is not modeled, or that the reader
    /// refuses for one of the limits in `within_limits`.
    pub fn named(&self) -> Option<Vec<u8>> {
        match self {
            Self::MessagePack(bytes) => {
                let map = ContainerMode::Map;
                rewrite(bytes, map, true)
                    .filter(|b| within_limits(b))
                    .and_then(sorted::sorted)
            }
            Self::Order(order) => order.encode(ContainerMode::Map).ok(),
            Self::MultiSig(record) => MultiSigEnvelope {
                signature_chain_id_le: record.signature_chain_id_le,
                signatures: &record.signatures,
                payload: record.payload,
                msgpack_action: &record.action.named()?,
            }
            .encode()
            .ok(),
        }
    }

    fn into_owned(self) -> SignedBody<'static> {
        match self {
            Self::MessagePack(bytes) => SignedBody::MessagePack(Cow::Owned(bytes.into_owned())),
            Self::Order(order) => SignedBody::Order(order),
            Self::MultiSig(m) => SignedBody::MultiSig(MultiSigRecord {
                signature_chain_id_le: m.signature_chain_id_le,
                signatures: m.signatures,
                payload: m.payload,
                action: Box::new(m.action.into_owned()),
            }),
        }
    }
}

/// Limits of the reader that the shared typed readers leave to their callers:
/// every price and size is below 2^63 - 1, p is at most 100,000,000 and a
/// leverage is not zero.
fn within_limits(action: &[u8]) -> bool {
    let word = |q: Quantity| q.atoms() < i64::MAX as u64;
    let order = |o: &Order| {
        let trigger = match o.order_type {
            OrderType::Trigger { trigger_px, .. } => word(trigger_px),
            OrderType::Limit(_) => true,
        };
        trigger && word(o.price) && word(o.size)
    };
    match OrderAction::decode(action) {
        Some(OrderAction::Order {
            orders, grouping, ..
        }) => orders.iter().all(order) && !matches!(grouping, Grouping::P(p) if p > MAX_PRIORITY),
        Some(OrderAction::Modify { modification, .. }) => order(&modification.order),
        Some(OrderAction::BatchModify { modifies, .. }) => modifies.iter().all(|m| order(&m.order)),
        Some(_) => true,
        None => match DecodedMultiSig::decode(action) {
            Some(multi) => within_limits(multi.action),
            None => !matches!(
                NamedAction::parse(action).and_then(|a| a.l1_action()),
                Some(L1Action::UpdateUserLeverage { leverage: 0, .. })
            ),
        },
    }
}

fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], BodyError> {
    let (head, rest) = bytes.split_first_chunk::<N>().ok_or(BodyError::Truncated)?;
    *bytes = rest;
    Ok(*head)
}

fn byte(bytes: &mut &[u8]) -> Result<u8, BodyError> {
    let (&head, rest) = bytes.split_first().ok_or(BodyError::MissingByte)?;
    *bytes = rest;
    Ok(head)
}

/// 0x7fff_ffff_ffff_ffff is refused as well as every larger word.
fn quantity(word: [u8; 8], error: BodyError) -> Result<Quantity, BodyError> {
    let word = u64::from_be_bytes(word);
    (word < i64::MAX as u64)
        .then(|| Quantity::from_atoms(word))
        .flatten()
        .ok_or(error)
}

fn decode_order(mut bytes: &[u8]) -> Result<OrderAction<'static>, BodyError> {
    let grouping = match u32::from_be_bytes(take(&mut bytes)?) {
        0 => Grouping::Na,
        1 => Grouping::NormalTpsl,
        2 => Grouping::PositionTpsl,
        n if n - 3 <= MAX_PRIORITY => Grouping::P(n - 3),
        _ => return Err(BodyError::Priority),
    };
    let builder = match byte(&mut bytes)? {
        0 => None,
        kind @ (2 | 3) => {
            let builder: Address = take(&mut bytes)?;
            let fee = u64::from_be_bytes(take(&mut bytes)?);
            let mut shares = Vec::new();
            if kind == 3 {
                let count = byte(&mut bytes)?;
                if count == 0 {
                    return Err(BodyError::BuilderKind);
                }
                for _ in 0..count {
                    shares.push(BuilderShare {
                        builder: take(&mut bytes)?,
                        share: u64::from_be_bytes(take(&mut bytes)?),
                    });
                }
            }
            Some(Builder {
                builder,
                fee,
                shares,
            })
        }
        _ => return Err(BodyError::BuilderKind),
    };
    let mut orders = Vec::new();
    while !bytes.is_empty() {
        // Codes 4 to 7 are triggers and carry a price, so a row is never at odds
        // with its flag here. 0x3be5340 alone also has errors 0x86 and 0x87.
        let flags = *bytes.get(20).ok_or(BodyError::Truncated)?;
        let len = 21 + 8 * usize::from(flags & 0x30 == 0x10) + 16 * usize::from(flags & 0x40 != 0);
        let (row, rest) = bytes.split_at_checked(len).ok_or(BodyError::Truncated)?;
        orders.push(decode_row(row, flags)?);
        bytes = rest;
    }
    Ok(OrderAction::Order {
        orders,
        grouping,
        builder,
    })
}

fn decode_row(row: &[u8], flags: u8) -> Result<Order, BodyError> {
    let mut bytes = row;
    let asset = u32::from_be_bytes(take(&mut bytes)?);
    let (price, size) = (take(&mut bytes)?, take(&mut bytes)?);
    byte(&mut bytes)?;
    // The trigger is checked before the two words that precede it.
    let trigger = if matches!(bytes.len(), 8 | 24) {
        Some(quantity(take(&mut bytes)?, BodyError::Price)?)
    } else {
        None
    };
    let cloid = if bytes.is_empty() {
        None
    } else {
        Some(take::<16>(&mut bytes)?)
    };
    let price = quantity(price, BodyError::Price)?;
    let size = quantity(size, BodyError::Size)?;
    let code = flags >> 2 & 15;
    let order_type = match (code, trigger) {
        (1, None) => OrderType::Limit(TimeInForce::Alo),
        (2, None) => OrderType::Limit(TimeInForce::Gtc),
        (3, None) => OrderType::Limit(TimeInForce::Ioc),
        (8, None) => OrderType::Limit(TimeInForce::FrontendMarket),
        (9, None) => OrderType::Limit(TimeInForce::LiquidationMarket),
        (4..=7, Some(trigger_px)) => OrderType::Trigger {
            is_market: code & 1 == 0,
            trigger_px,
            tpsl: if code < 6 {
                TriggerKind::TakeProfit
            } else {
                TriggerKind::StopLoss
            },
        },
        _ => return Err(BodyError::OrderType(code)),
    };
    Ok(Order {
        asset,
        is_buy: flags & 1 != 0,
        price,
        size,
        reduce_only: flags & 2 != 0,
        order_type,
        cloid,
    })
}

/// Selector byte 1 and the order form, as written by 0x37b97a0 for the block
/// observer. Bit 7 of a row flag is never set here and ignored by the reader.
pub fn encode_order(
    orders: &[Order],
    grouping: Grouping,
    builder: Option<&Builder>,
) -> Result<Vec<u8>, OrderBodyError> {
    let group = match grouping {
        Grouping::Na => 0,
        Grouping::NormalTpsl => 1,
        Grouping::PositionTpsl => 2,
        Grouping::P(n) if n <= MAX_PRIORITY => n + 3,
        Grouping::P(_) => return Err(OrderBodyError::Priority),
    };
    let mut out = vec![1];
    out.extend(u32::to_be_bytes(group));
    if let Some(b) = builder {
        out.push(if b.shares.is_empty() { 2 } else { 3 });
        out.extend(b.builder);
        out.extend(b.fee.to_be_bytes());
        if !b.shares.is_empty() {
            out.push(u8::try_from(b.shares.len()).map_err(|_| OrderBodyError::TooManyShares)?);
            for share in &b.shares {
                out.extend(share.builder);
                out.extend(share.share.to_be_bytes());
            }
        }
    } else {
        out.push(0);
    }
    for order in orders {
        let (code, trigger) = match order.order_type {
            OrderType::Limit(TimeInForce::Alo) => (1, None),
            OrderType::Limit(TimeInForce::Gtc) => (2, None),
            OrderType::Limit(TimeInForce::Ioc) => (3, None),
            OrderType::Limit(TimeInForce::FrontendMarket) => (8, None),
            OrderType::Limit(TimeInForce::LiquidationMarket) => (9, None),
            OrderType::Trigger {
                is_market,
                trigger_px,
                tpsl,
            } => (
                5 - u8::from(is_market) + 2 * u8::from(tpsl == TriggerKind::StopLoss),
                Some(trigger_px),
            ),
        };
        out.extend(order.asset.to_be_bytes());
        out.extend(order.price.atoms().to_be_bytes());
        out.extend(order.size.atoms().to_be_bytes());
        out.push(
            u8::from(order.is_buy)
                | u8::from(order.reduce_only) << 1
                | code << 2
                | u8::from(order.cloid.is_some()) << 6,
        );
        if let Some(px) = trigger {
            out.extend(px.atoms().to_be_bytes());
        }
        out.extend(order.cloid.iter().flatten());
    }
    Ok(out)
}

fn value<'a, T: named::Decode<'a>>(bytes: &'a [u8]) -> Option<T> {
    let mut r = Reader::body(bytes, None);
    let v = T::read(&mut r)?;
    r.done().then_some(v)
}

/// One MessagePack value head, after the length checks. Strings that are not
/// UTF-8 reach a visitor as bytes, like binary values.
enum Head<'a> {
    Uint(u64),
    Int(i64),
    Text(&'a str),
    Bytes(&'a [u8]),
    Array(usize),
    Map(usize),
    Ext,
    Other,
}

/// Depth the reader starts with, before the record's own container.
const DEPTH: usize = 32;

/// The reader of 0x31fe860: rmp-serde 1.3 over a slice, with the visitors of
/// the record types. Every failure is the same error, 0xc0.
struct Pack<'a>(&'a [u8]);

impl<'a> Pack<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn number(&mut self, width: usize) -> Option<u64> {
        let mut word = [0; 8];
        word[8 - width..].copy_from_slice(self.take(width)?);
        Some(u64::from_be_bytes(word))
    }

    fn head(&mut self) -> Option<Head<'a>> {
        let marker = self.take(1)?[0];
        let text = |bytes: &'a [u8]| match std::str::from_utf8(bytes) {
            Ok(text) => Head::Text(text),
            Err(_) => Head::Bytes(bytes),
        };
        Some(match marker {
            0..=0x7f => Head::Uint(marker.into()),
            0x80..=0x8f => Head::Map((marker & 15).into()),
            0x90..=0x9f => Head::Array((marker & 15).into()),
            0xa0..=0xbf => text(self.take((marker & 31).into())?),
            0xc0 | 0xc2 | 0xc3 => Head::Other,
            0xc1 => return None,
            0xc4..=0xc6 => {
                let n = self.number(1 << (marker - 0xc4))?;
                Head::Bytes(self.take(usize::try_from(n).ok()?)?)
            }
            0xc7..=0xc9 => {
                let n = self.number(1 << (marker - 0xc7))?;
                self.take(usize::try_from(n).ok()?.checked_add(1)?)?;
                Head::Ext
            }
            0xca | 0xcb => {
                self.take(4 << (marker - 0xca))?;
                Head::Other
            }
            0xcc..=0xcf => Head::Uint(self.number(1 << (marker - 0xcc))?),
            0xd0..=0xd3 => {
                let width = 1 << (marker - 0xd0);
                let shift = 64 - 8 * width;
                Head::Int(((self.number(width)? << shift) as i64) >> shift)
            }
            0xd4..=0xd8 => {
                self.take((1 << (marker - 0xd4)) + 1)?;
                Head::Ext
            }
            0xd9..=0xdb => {
                let n = self.number(1 << (marker - 0xd9))?;
                text(self.take(usize::try_from(n).ok()?)?)
            }
            0xdc | 0xdd => Head::Array(usize::try_from(self.number(2 << (marker - 0xdc))?).ok()?),
            0xde | 0xdf => Head::Map(usize::try_from(self.number(2 << (marker - 0xde))?).ok()?),
            0xe0..=0xff => Head::Int((marker as i8).into()),
        })
    }

    /// Read and drop one value. Containers and extensions each use one level,
    /// and the last level is an error.
    fn skip(&mut self, depth: usize) -> Option<()> {
        let items = match self.head()? {
            Head::Array(n) => n,
            Head::Map(n) => n.checked_mul(2)?,
            Head::Ext => 0,
            _ => return Some(()),
        };
        let depth = depth - 1;
        if depth == 0 {
            return None;
        }
        for _ in 0..items {
            self.skip(depth)?;
        }
        Some(())
    }

    fn u8(&mut self) -> Option<u8> {
        match self.head()? {
            Head::Uint(n) => n.try_into().ok(),
            Head::Int(n) => n.try_into().ok(),
            _ => None,
        }
    }

    fn u8s(&mut self, count: usize) -> Option<Vec<u8>> {
        // The count is not trusted for an allocation.
        (0..count).map(|_| self.u8()).collect()
    }

    /// `U256` through impl-serde: hex text with or without `0x`, or 1 to 32
    /// big-endian bytes.
    fn u256_le(&mut self) -> Option<[u8; 32]> {
        let bytes = match self.head()? {
            Head::Text(text) => {
                let text = text.strip_prefix("0x").unwrap_or(text);
                if text.is_empty() || text.len() > 64 {
                    return None;
                }
                hex(text)?
            }
            Head::Bytes(bytes) if !bytes.is_empty() => bytes.to_vec(),
            Head::Array(n) if n > 0 => self.u8s(n)?,
            _ => return None,
        };
        if bytes.len() > 32 {
            return None;
        }
        let mut word = [0; 32];
        for (out, byte) in word.iter_mut().zip(bytes.iter().rev()) {
            *out = *byte;
        }
        Some(word)
    }

    /// 40 hex characters in either case, with or without `0x`, or 20 bytes.
    fn address(&mut self) -> Option<Address> {
        match self.head()? {
            Head::Text(text) => {
                let text = text.strip_prefix("0x").unwrap_or(text);
                let mut address = [0; 20];
                if text.len() != 40 {
                    return None;
                }
                // Blanks leave zeros at the end.
                for (out, byte) in address.iter_mut().zip(hex(text)?) {
                    *out = byte;
                }
                Some(address)
            }
            Head::Bytes(bytes) => bytes.try_into().ok(),
            Head::Array(n) => self.u8s(n)?.try_into().ok(),
            _ => None,
        }
    }

    // The buffered Serde identifier reader accepts positive fixint,
    // U8 and U64. U16 and U32 are distinct values and reach error 0xc0.
    fn buffered_field(&mut self, names: &[&str]) -> Option<Option<usize>> {
        if matches!(self.0.first()?, 0xcd | 0xce) {
            return None;
        }
        self.field(names)
    }

    fn buffered_key(&mut self, names: &[&str]) -> Option<usize> {
        self.buffered_field(names)?
    }

    // The enclosing variant determines which missing map fields have defaults.
    fn buffered_fields<const N: usize>(
        &mut self,
        names: &[&str; N],
    ) -> Option<[Option<&'a [u8]>; N]> {
        self.record_fields(names, N, false)
    }

    fn record_fields<const N: usize>(
        &mut self,
        names: &[&str; N],
        min_array: usize,
        ignore_unknown: bool,
    ) -> Option<[Option<&'a [u8]>; N]> {
        let (count, map) = match self.head()? {
            Head::Map(n) if ignore_unknown || n <= N => (n, true),
            Head::Array(n) if (min_array..=N).contains(&n) => (n, false),
            _ => return None,
        };
        let mut fields = [None; N];
        for i in 0..count {
            let index = if map {
                match self.buffered_field(names)? {
                    Some(index) => index,
                    None if ignore_unknown => {
                        self.skip(DEPTH - 2)?;
                        continue;
                    }
                    None => return None,
                }
            } else {
                i
            };
            if fields[index].is_some() {
                return None;
            }
            let bytes = self.0;
            self.skip(DEPTH - 2)?;
            fields[index] = Some(&bytes[..bytes.len() - self.0.len()]);
        }
        if !self.0.is_empty() {
            return None;
        }
        Some(fields)
    }

    fn unsigned(&mut self) -> Option<u64> {
        let n = match self.head()? {
            Head::Uint(n) => n,
            Head::Int(n) => n.try_into().ok()?,
            _ => return None,
        };
        self.0.is_empty().then_some(n)
    }

    fn next_str(&mut self) -> Option<&'a str> {
        match self.head()? {
            Head::Text(s) => Some(s),
            Head::Bytes(b) => std::str::from_utf8(b).ok(),
            _ => None,
        }
    }

    fn buffered_str(&mut self) -> Option<&'a str> {
        let s = self.next_str()?;
        self.0.is_empty().then_some(s)
    }

    // #115 requires a nonzero u32 in both registration requests and table updates.
    fn margin_table_id(&mut self) -> Option<u32> {
        let id = u32::try_from(self.unsigned()?).ok()?;
        (id != 0).then_some(id)
    }

    // Buffered coin maps accept both a map and an array of key/value pairs.
    // Both writers emit sorted pairs, and repeated keys are errors.
    fn coin_map<T>(&mut self, read: impl Fn(&mut Self) -> Option<T>) -> Option<Vec<(&'a str, T)>> {
        let (count, pairs) = match self.head()? {
            Head::Map(n) => (n, false),
            Head::Array(n) => (n, true),
            _ => return None,
        };
        let mut entries = std::collections::BTreeMap::new();
        for _ in 0..count {
            if pairs && !matches!(self.head()?, Head::Array(2)) {
                return None;
            }
            let coin = self.next_str()?;
            let start = self.0;
            self.skip(DEPTH - 2 - usize::from(pairs))?;
            let item = read(&mut Pack(&start[..start.len() - self.0.len()]))?;
            if entries.insert(coin, item).is_some() {
                return None;
            }
        }
        // Like record_fields, the map must be the whole remaining value:
        // trailing bytes after it are not part of the action.
        self.0.is_empty().then(|| entries.into_iter().collect())
    }

    fn deploy_map(&mut self, index: usize, mode: ContainerMode) -> Option<Vec<u8>> {
        use super::nested::{
            perp::{DeployerFee, PerpDeploy},
            NestedAction,
        };
        let deploy = match index {
            6 => PerpDeploy::SetMarginTableIds(self.coin_map(Self::margin_table_id)?),
            7 => PerpDeploy::SetOpenInterestCaps(self.coin_map(|cap| {
                if cap.0 == [0xc0] {
                    Some(None)
                } else {
                    cap.unsigned().map(Some)
                }
            })?),
            8 => PerpDeploy::SetFundingMultipliers(self.coin_map(Self::buffered_str)?),
            9 => PerpDeploy::SetFundingInterestRates(self.coin_map(Self::buffered_str)?),
            10 => PerpDeploy::SetFundingClamps(self.coin_map(Self::buffered_str)?),
            12 => PerpDeploy::SetMarginModes(self.coin_map(Self::margin_mode)?),
            13 => PerpDeploy::SetDeployerFees(self.coin_map(|fee| {
                let [scale, growth] = fee.record_fields(&["scale", "growthMode"], 2, true)?;
                Some(DeployerFee {
                    scale: Pack(scale?).buffered_str()?,
                    growth_mode: value(growth?)?,
                })
            })?),
            _ => return None,
        };
        NestedAction::PerpDeploy(deploy).encode(mode).ok()
    }

    fn margin_mode(&mut self) -> Option<super::nested::perp::MarginMode> {
        use super::nested::perp::MarginMode;
        let bytes = self.0;
        match self.head()? {
            Head::Text(_) => value(bytes),
            Head::Map(1) => {
                let key = self.buffered_key(&["normal", "noCross", "strictIsolated"])?;
                // Unit variants accept nil or an empty map.
                let unit =
                    self.0 == [0xc0] || (matches!(self.head()?, Head::Map(0)) && self.0.is_empty());
                unit.then_some(
                    [
                        MarginMode::Normal,
                        MarginMode::NoCross,
                        MarginMode::StrictIsolated,
                    ][key],
                )
            }
            _ => None,
        }
    }

    // #115 0x39f5470 and 0x3a22ee0 reject unknown request keys. Their
    // enclosing variant and the optional schema both skip unknown keys.
    fn register_asset(&mut self, index: usize, mode: ContainerMode) -> Option<Vec<u8>> {
        use super::nested::{
            perp::{
                AssetRequest, AssetRequest2, DexSchema, PerpDeploy, RegisterAsset, RegisterAsset2,
            },
            NestedAction,
        };
        let [gas, request, dex, schema] =
            self.record_fields(&["maxGas", "assetRequest", "dex", "schema"], 4, true)?;
        let max_gas = match gas {
            None | Some([0xc0]) => None,
            Some(bytes) => Some(Pack(bytes).unsigned()?),
        };
        let dex = Pack(dex?).buffered_str()?;
        let schema = match schema {
            None | Some([0xc0]) => None,
            Some(bytes) => {
                let [name, token, updater, star] = Pack(bytes).record_fields(
                    &["fullName", "collateralToken", "oracleUpdater", "isStar"],
                    3,
                    true,
                )?;
                Some(DexSchema {
                    full_name: Pack(name?).buffered_str()?,
                    collateral_token: Pack(token?).unsigned()?,
                    oracle_updater: match updater {
                        None | Some([0xc0]) => None,
                        Some(bytes) => Some(Pack(bytes).address()?),
                    },
                    is_star: value(star.unwrap_or(&[0xc2]))?,
                })
            }
        };
        let last = if index == 0 {
            "onlyIsolated"
        } else {
            "marginMode"
        };
        let [coin, sz, px, table, flag] = Pack(request?).buffered_fields(&[
            "coin",
            "szDecimals",
            "oraclePx",
            "marginTableId",
            last,
        ])?;
        let coin = Pack(coin?).buffered_str()?;
        let sz_decimals = Pack(sz?).unsigned()?.try_into().ok()?;
        let oracle_px = Pack(px?).buffered_str()?;
        let margin_table_id = Pack(table?).margin_table_id()?;
        let deploy = if index == 0 {
            PerpDeploy::RegisterAsset(RegisterAsset {
                max_gas,
                dex,
                schema,
                asset_request: AssetRequest {
                    coin,
                    sz_decimals,
                    oracle_px,
                    margin_table_id,
                    only_isolated: value(flag?)?,
                },
            })
        } else {
            PerpDeploy::RegisterAsset2(RegisterAsset2 {
                max_gas,
                dex,
                schema,
                asset_request: AssetRequest2 {
                    coin,
                    sz_decimals,
                    oracle_px,
                    margin_table_id,
                    margin_mode: Pack(flag?).margin_mode()?,
                },
            })
        };
        NestedAction::PerpDeploy(deploy).encode(mode).ok()
    }

    fn rebalance(&mut self, mode: ContainerMode) -> Option<Vec<u8>> {
        use super::nested::{
            outcome::{EvmRebalance, ValidatorL1Vote},
            NestedAction,
        };

        let [token, technical, treasury, evm, contract] = self.buffered_fields(&[
            "token",
            "technicalStaker",
            "treasuryStaker",
            "treasuryEvmAddress",
            "evmRebalanceContract",
        ])?;
        let item = EvmRebalance {
            token: Pack(token?).unsigned()?,
            technical_staker: Pack(technical?).address()?,
            treasury_staker: Pack(treasury?).address()?,
            treasury_evm_address: Pack(evm?).address()?,
            evm_rebalance_contract: Pack(contract?).address()?,
        };
        NestedAction::ValidatorL1Vote(ValidatorL1Vote::E(item))
            .encode(mode)
            .ok()
    }

    // #115 0x3b099e0. A map can omit any field. An array needs all seven.
    fn change_profile(&mut self, mode: ContainerMode) -> Option<Vec<u8>> {
        use super::nested::{CValidator, NestedAction};

        let names = [
            "node_ip",
            "name",
            "description",
            "unjailed",
            "disable_delegations",
            "commission_bps",
            "signer",
        ];
        let [ip, name, description, unjailed, disabled, commission, signer] =
            self.buffered_fields(&names)?;
        let signer = match signer {
            None | Some([0xc0]) => None,
            Some(bytes) => Some(Pack(bytes).address()?),
        };
        NestedAction::CValidator(CValidator::ChangeProfile {
            node_ip: value(ip.unwrap_or(&[0xc0]))?,
            name: value(name.unwrap_or(&[0xc0]))?,
            description: value(description.unwrap_or(&[0xc0]))?,
            unjailed: value(unjailed.unwrap_or(&[0xc2]))?,
            disable_delegations: value(disabled.unwrap_or(&[0xc0]))?,
            commission_bps: value(commission.unwrap_or(&[0xc0]))?,
            signer,
        })
        .encode(mode)
        .ok()
    }

    /// One field name or index. `None` inside is a field to skip.
    fn field(&mut self, names: &[&str]) -> Option<Option<usize>> {
        let name = match self.head()? {
            Head::Text(text) => text.as_bytes(),
            Head::Bytes(bytes) => bytes,
            Head::Uint(n) => return Some(usize::try_from(n).ok().filter(|&n| n < names.len())),
            _ => return None,
        };
        Some(names.iter().position(|n| n.as_bytes() == name))
    }

    /// A derived struct reader: an array of exactly the fields, or a map in any
    /// order. A repeated field is an error and an unknown one is skipped.
    fn structure(
        &mut self,
        names: &[&str],
        depth: usize,
        mut read: impl FnMut(&mut Self, usize) -> Option<()>,
    ) -> Option<()> {
        let count = match self.head()? {
            Head::Array(n) if n == names.len() => {
                return (0..n).try_for_each(|index| read(self, index));
            }
            Head::Map(n) => n,
            _ => return None,
        };
        let mut seen = 0u8;
        for _ in 0..count {
            match self.field(names)? {
                Some(index) if seen >> index & 1 == 0 => {
                    seen |= 1 << index;
                    read(self, index)?;
                }
                Some(_) => return None,
                None => self.skip(depth)?,
            }
        }
        (seen.count_ones() as usize == names.len()).then_some(())
    }

    fn signature(&mut self, depth: usize) -> Option<[u8; 65]> {
        let mut signature = [0; 65];
        self.structure(&["r", "s", "v"], depth, |pack, index| {
            match index {
                0 => signature[..32].copy_from_slice(&pack.u256_le()?),
                1 => signature[32..64].copy_from_slice(&pack.u256_le()?),
                _ => signature[64] = pack.u8()?,
            }
            Some(())
        })?;
        Some(signature)
    }
}

/// impl-serde skips blanks between digits but counts them for the length and
/// for the pairing, so a digit left without a partner is lost.
fn hex(text: &str) -> Option<Vec<u8>> {
    let mut bytes = Vec::with_capacity(32);
    let (mut half, mut byte) = (text.len() % 2, 0u8);
    for ch in text.bytes() {
        if matches!(ch, b' ' | b'\r' | b'\n' | b'\t') {
            continue;
        }
        byte = byte << 4 | (ch as char).to_digit(16)? as u8;
        half += 1;
        if half == 2 {
            half = 0;
            bytes.push(byte);
        }
    }
    Some(bytes)
}

/// The first MessagePack value, and whether it is the MultiSig action.
fn framed(bytes: &[u8]) -> Option<(&[u8], bool)> {
    let mut pack = Pack(bytes);
    pack.skip(DEPTH)?;
    let action = &bytes[..bytes.len() - pack.0.len()];
    let mut head = Pack(action);
    let multi_sig = match head.head()? {
        Head::Map(n) => {
            let mut found = false;
            for _ in 0..n {
                let key = head.head()?;
                if matches!(key, Head::Text("type")) {
                    found = matches!(head.head()?, Head::Text("multiSig"));
                    break;
                }
                if matches!(key, Head::Array(_) | Head::Map(_)) {
                    return None;
                }
                head.skip(DEPTH)?;
            }
            found
        }
        Head::Array(n) if n > 0 => matches!(head.head()?, Head::Text("multiSig")),
        _ => return None,
    };
    Some((action, multi_sig))
}

impl<'a> MultiSigRecord<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Self, BodyError> {
        let mut record = (None, None, None, None, None);
        let mut pack = Pack(bytes);
        pack.structure(
            &[
                "signature_chain_id",
                "multi_sig_user",
                "signatures",
                "outer_signer",
                "inner_custom_vec",
            ],
            DEPTH - 1,
            |pack, index| {
                match index {
                    0 => record.0 = Some(pack.u256_le()?),
                    1 => record.1 = Some(pack.address()?),
                    2 => {
                        let count = match pack.head()? {
                            Head::Array(n) => n,
                            Head::Bytes([]) => 0,
                            _ => return None,
                        };
                        let mut signatures = Vec::new();
                        for _ in 0..count {
                            signatures.push(pack.signature(DEPTH - 3)?);
                        }
                        record.2 = Some(signatures);
                    }
                    3 => record.3 = Some(pack.address()?),
                    _ => {
                        record.4 = Some(match pack.head()? {
                            Head::Text(text) => Cow::Borrowed(text.as_bytes()),
                            Head::Bytes(bytes) => Cow::Borrowed(bytes),
                            Head::Array(n) => Cow::Owned(pack.u8s(n)?),
                            _ => return None,
                        });
                    }
                }
                Some(())
            },
        )
        .ok_or(BodyError::MessagePack)?;
        // All five are set: the record reader has counted them.
        let (Some(signature_chain_id_le), Some(user), Some(signatures), Some(signer), Some(inner)) =
            record
        else {
            return Err(BodyError::MessagePack);
        };
        let action = match inner {
            Cow::Borrowed(bytes) => SignedBody::decode(bytes, false)?,
            Cow::Owned(bytes) => SignedBody::decode(&bytes, false)?.into_owned(),
        };
        Ok(Self {
            signature_chain_id_le,
            signatures,
            payload: MultiSigPayload {
                payload_multi_sig_user: user,
                outer_signer: signer,
            },
            action: Box::new(action),
        })
    }
}
