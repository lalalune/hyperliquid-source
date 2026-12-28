//! Order bodies observed at 0x2bce570 and the two L1 recovery callers.
//! See RE-005-node115-order-signing for the input layouts and boundary cases.
use super::{
    l1::WriteValue,
    msgpack::{prefixed_hex, Writer},
    named::{Decode, Reader},
    ContainerMode, LengthOverflow, MultiSigPayload,
};
use crate::{
    rmp_signable,
    variants::{ActionVariantInfo, ACTION_VARIANTS},
    ActionContext, Address,
};
use l1_shared::agent_wire::{AgentWireError, PrettyJsonState};

/// Price or size in units of 10^-8. 0x41c57fe leaves the normal formatting
/// path when the high bit is set. Keep that case out of the writer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Quantity(u64);

impl Quantity {
    pub fn from_atoms(value: u64) -> Option<Self> {
        (value < 1 << 63).then_some(Self(value))
    }

    pub fn atoms(self) -> u64 {
        self.0
    }
}

impl WriteValue for Quantity {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        let whole = self.0 / 100_000_000;
        let fraction = self.0 % 100_000_000;
        if fraction == 0 {
            return whole.to_string().as_str().write(w);
        }
        format!("{whole}.{fraction:08}")
            .trim_end_matches('0')
            .write(w)
    }
}

impl Decode<'_> for Quantity {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let text = <&str>::read(r)?;
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        if whole.is_empty()
            || whole.len() > 11
            || fraction.len() > 8
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return None;
        }
        let mut n = whole.parse::<u64>().ok()?;
        for b in fraction.bytes().chain(std::iter::repeat(b'0')).take(8) {
            n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
        }
        // The enclosing byte comparison also enforces minimal decimal form.
        Self::from_atoms(n)
    }
}

impl WriteValue for [u8; 16] {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        prefixed_hex(&self)?.as_str().write(w)
    }
}

impl<T: WriteValue + Copy> WriteValue for &[T] {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.array(self.len())?;
        for &item in self {
            item.write(w)?;
        }
        Ok(())
    }
}

impl<'a, T: Decode<'a>> Decode<'a> for Vec<T> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        let mut items = Vec::new();
        // Do not preallocate from an untrusted array32 header.
        if r.vote_maps && T::PAIR && matches!(r.peek()?, 0x80..=0x8f | 0xde | 0xdf) {
            for _ in 0..r.vote_map_len()? {
                items.push(T::map_entry(r)?);
            }
        } else {
            for _ in 0..r.array_len()? {
                items.push(T::read(r)?);
            }
        }
        Some(items)
    }
}

macro_rules! record {
    ($name:ident $(<$lt:lifetime>)? { $($field:ident : $ty:ty => $key:literal),+ }) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name $(<$lt>)? { $(pub $field: $ty),+ }

        impl $(<$lt>)? WriteValue for $name $(<$lt>)? {
            fn write(self, w:&mut Writer)->Result<(),LengthOverflow> {
                w.structure([$($key),+].len() as u8);
                $(w.entry($key,self.$field)?;)+
                Ok(())
            }
        }
        impl<'a> Decode<'a> for $name $(<$lt>)? {
            fn read(r:&mut Reader<'a>)->Option<Self> {
                if r.structure()? != [$($key),+].len() as u8 { return None; }
                Some(Self { $($field:r.field($key)?),+ })
            }
        }
    }
}

record!(Cancel { asset:u32 => "a", oid:u64 => "o" });
record!(CancelByCloid { asset:u32 => "asset", cloid:[u8;16] => "cloid" });
record!(Modification { oid:OrderId => "oid", order:Order => "order" });
record!(BuilderShare { builder:Address => "b", share:u64 => "s" });
record!(Twap { asset:u32 => "a", is_buy:bool => "b", size:Quantity => "s",
    reduce_only:bool => "r", minutes:u64 => "m", randomize:bool => "t" });
record!(TwapTrigger<'a> { p:&'a str => "p", a:bool => "a" });
record!(TwapDetails<'a> { t:Option<TwapTrigger<'a>> => "t", s:Option<&'a str> => "s" });

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderId {
    Numeric(u64),
    Client([u8; 16]),
}

impl WriteValue for OrderId {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Numeric(n) => n.write(w),
            Self::Client(c) => c.write(w),
        }
    }
}
impl Decode<'_> for OrderId {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        match r.peek()? {
            0xd9 => Some(Self::Client(<[u8; 16]>::read(r)?)),
            _ => Some(Self::Numeric(u64::read(r)?)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeInForce {
    Alo,
    Ioc,
    Gtc,
    FrontendMarket,
    LiquidationMarket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerKind {
    TakeProfit,
    StopLoss,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderType {
    Limit(TimeInForce),
    Trigger {
        is_market: bool,
        trigger_px: Quantity,
        tpsl: TriggerKind,
    },
}

impl WriteValue for OrderType {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        // Externally tagged enums keep the outer map in compact mode.
        w.bytes.push(0x81);
        match self {
            Self::Limit(tif) => {
                "limit".write(w)?;
                w.structure(1);
                w.entry(
                    "tif",
                    match tif {
                        TimeInForce::Alo => "Alo",
                        TimeInForce::Ioc => "Ioc",
                        TimeInForce::Gtc => "Gtc",
                        TimeInForce::FrontendMarket => "FrontendMarket",
                        TimeInForce::LiquidationMarket => "LiquidationMarket",
                    },
                )
            }
            Self::Trigger {
                is_market,
                trigger_px,
                tpsl,
            } => {
                "trigger".write(w)?;
                w.structure(3);
                w.entry("isMarket", is_market)?;
                w.entry("triggerPx", trigger_px)?;
                w.entry(
                    "tpsl",
                    match tpsl {
                        TriggerKind::TakeProfit => "tp",
                        TriggerKind::StopLoss => "sl",
                    },
                )
            }
        }
    }
}

impl Decode<'_> for OrderType {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        r.expect(0x81)?;
        match (<&str>::read(r)?, r.structure()?) {
            ("limit", 1) => Some(Self::Limit(match r.field::<&str>("tif")? {
                "Alo" => TimeInForce::Alo,
                "Ioc" => TimeInForce::Ioc,
                "Gtc" => TimeInForce::Gtc,
                "FrontendMarket" => TimeInForce::FrontendMarket,
                "LiquidationMarket" => TimeInForce::LiquidationMarket,
                _ => return None,
            })),
            ("trigger", 3) => Some(Self::Trigger {
                is_market: r.field("isMarket")?,
                trigger_px: r.field("triggerPx")?,
                tpsl: match r.field::<&str>("tpsl")? {
                    "tp" => TriggerKind::TakeProfit,
                    "sl" => TriggerKind::StopLoss,
                    _ => return None,
                },
            }),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Order {
    pub asset: u32,
    pub is_buy: bool,
    pub price: Quantity,
    pub size: Quantity,
    pub reduce_only: bool,
    pub order_type: OrderType,
    pub cloid: Option<[u8; 16]>,
}

impl WriteValue for Order {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(6 + u8::from(self.cloid.is_some()));
        w.entry("a", self.asset)?;
        w.entry("b", self.is_buy)?;
        w.entry("p", self.price)?;
        w.entry("s", self.size)?;
        w.entry("r", self.reduce_only)?;
        w.entry("t", self.order_type)?;
        if let Some(c) = self.cloid {
            w.entry("c", c)?;
        }
        Ok(())
    }
}

// Nested order map key dispatch at #115 VA 0x205c163. Keep each fixstr
// pair together for both reading and checking against the canonical writer.
#[derive(Clone, Copy)]
pub(super) enum OrderKey {
    Asset,
    IsBuy,
    Price,
    Size,
    ReduceOnly,
    OrderType,
    Cloid,
}

impl OrderKey {
    pub(super) fn spellings(self) -> (&'static [u8], &'static [u8]) {
        match self {
            Self::Asset => (b"\xa1a", b"\xa5asset"),
            Self::IsBuy => (b"\xa1b", b"\xa5isBuy"),
            Self::Price => (b"\xa1p", b"\xa7limitPx"),
            Self::Size => (b"\xa1s", b"\xa2sz"),
            Self::ReduceOnly => (b"\xa1r", b"\xaareduceOnly"),
            Self::OrderType => (b"\xa1t", b"\xa9orderType"),
            Self::Cloid => (b"\xa1c", b"\xa5cloid"),
        }
    }
}

impl Decode<'_> for Order {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let n = r.structure()?;
        if !(6..=7).contains(&n) {
            return None;
        }
        Some(Self {
            asset: r.order_field(OrderKey::Asset)?,
            is_buy: r.order_field(OrderKey::IsBuy)?,
            price: r.order_field(OrderKey::Price)?,
            size: r.order_field(OrderKey::Size)?,
            reduce_only: r.order_field(OrderKey::ReduceOnly)?,
            order_type: r.order_field(OrderKey::OrderType)?,
            cloid: if n == 7 {
                Some(r.order_field(OrderKey::Cloid)?)
            } else {
                None
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    P(u32),
}

impl WriteValue for Grouping {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        match self {
            Self::Na => "na".write(w),
            Self::NormalTpsl => "normalTpsl".write(w),
            Self::PositionTpsl => "positionTpsl".write(w),
            Self::P(value) => {
                w.bytes.push(0x81);
                "p".write(w)?;
                value.write(w)
            }
        }
    }
}

impl Decode<'_> for Grouping {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        if r.peek()? == 0x81 {
            r.expect(0x81)?;
            if <&str>::read(r)? != "p" {
                return None;
            }
            return Some(Self::P(u32::read(r)?));
        }
        match <&str>::read(r)? {
            "na" => Some(Self::Na),
            "normalTpsl" => Some(Self::NormalTpsl),
            "positionTpsl" => Some(Self::PositionTpsl),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Builder {
    pub builder: Address,
    pub fee: u64,
    pub shares: Vec<BuilderShare>,
}

impl WriteValue for &Builder {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        w.structure(2 + u8::from(!self.shares.is_empty()));
        w.entry("b", self.builder)?;
        w.entry("f", self.fee)?;
        if !self.shares.is_empty() {
            w.entry("s", self.shares.as_slice())?;
        }
        Ok(())
    }
}

impl Decode<'_> for Builder {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let count = r.structure()?;
        if !(2..=3).contains(&count) {
            return None;
        }
        Some(Self {
            builder: r.field("b")?,
            fee: r.field("f")?,
            shares: if count == 2 {
                Vec::new()
            } else {
                r.field("s")?
            },
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retracement<'a> {
    Pct(&'a str),
    Px(&'a str),
}

impl WriteValue for Retracement<'_> {
    fn write(self, w: &mut Writer) -> Result<(), LengthOverflow> {
        let (kind, value) = match self {
            Self::Pct(v) => ("pct", v),
            Self::Px(v) => ("px", v),
        };
        w.bytes.push(0x81);
        kind.write(w)?;
        value.write(w)
    }
}

impl<'a> Decode<'a> for Retracement<'a> {
    fn read(r: &mut Reader<'a>) -> Option<Self> {
        r.expect(0x81)?;
        match <&str>::read(r)? {
            "pct" => Some(Self::Pct(<&str>::read(r)?)),
            "px" => Some(Self::Px(<&str>::read(r)?)),
            _ => None,
        }
    }
}

/// The optional flags a and f retain their wire names. Their effects in
/// the execution engine are outside the signing codec.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OrderAction<'a> {
    BatchModify {
        modifies: Vec<Modification>,
        a: bool,
    },
    Cancel {
        cancels: Vec<Cancel>,
        f: bool,
    },
    CancelByCloid {
        cancels: Vec<CancelByCloid>,
        f: bool,
    },
    Modify {
        modification: Modification,
        a: bool,
    },
    Order {
        orders: Vec<Order>,
        grouping: Grouping,
        builder: Option<Builder>,
    },
    TwapOrder {
        twap: Twap,
        details: Option<TwapDetails<'a>>,
    },
    TrailingStop {
        asset: u32,
        is_buy: bool,
        size: &'a str,
        reduce_only: bool,
        retracement: Retracement<'a>,
        activation_px: Option<&'a str>,
    },
}

impl<'a> OrderAction<'a> {
    pub(super) const fn supports(index: usize) -> bool {
        matches!(index, 2 | 3 | 4 | 12 | 14 | 36 | 89)
    }
    pub fn variant(&self) -> &'static ActionVariantInfo {
        &ACTION_VARIANTS[match self {
            Self::BatchModify { .. } => 2,
            Self::Cancel { .. } => 3,
            Self::CancelByCloid { .. } => 4,
            Self::Modify { .. } => 12,
            Self::Order { .. } => 14,
            Self::TwapOrder { .. } => 36,
            Self::TrailingStop { .. } => 89,
        }]
    }

    /// Append the tagged pretty JSON written by #115 at 0x46d4190 for variant 89.
    /// Other orders leave the writer untouched and return `Ok(false)`.
    /// As for agent records, a depth overflow returns an error in place of a panic.
    /// An overflow entering the nested object leaves the already written prefix.
    pub fn write_trailing_stop_pretty_json(
        &self,
        state: &mut PrettyJsonState<'_>,
        out: &mut Vec<u8>,
    ) -> Result<bool, AgentWireError> {
        use l1_shared::agent_wire::{finish_json_object, write_json_key, write_json_string};
        use std::io::Write;

        let Self::TrailingStop {
            asset,
            is_buy,
            size,
            reduce_only,
            retracement,
            activation_px,
        } = self
        else {
            return Ok(false);
        };
        let (kind, value) = match retracement {
            Retracement::Pct(v) => ("pct", v),
            Retracement::Px(v) => ("px", v),
        };

        state.begin_json_object(out)?;
        let mut first = true;
        write_json_key(out, state, &mut first, b"type");
        write_json_string(out, self.variant().wire_name);
        state.has_value = true;
        write_json_key(out, state, &mut first, b"asset");
        write!(out, "{asset}").expect("writing to Vec<u8>");
        write_json_key(out, state, &mut first, b"isBuy");
        out.extend_from_slice(if *is_buy { b"true" } else { b"false" });
        write_json_key(out, state, &mut first, b"sz");
        write_json_string(out, size);
        write_json_key(out, state, &mut first, b"reduceOnly");
        out.extend_from_slice(if *reduce_only { b"true" } else { b"false" });
        write_json_key(out, state, &mut first, b"retracement");
        state.begin_json_object(out)?;
        let mut inner_first = true;
        write_json_key(out, state, &mut inner_first, kind.as_bytes());
        write_json_string(out, value);
        state.has_value = true;
        finish_json_object(out, state);

        // 0x46d475f writes the key before 0x46d479e tests the Option niche.
        write_json_key(out, state, &mut first, b"activationPx");
        match activation_px {
            Some(price) => write_json_string(out, price),
            None => out.extend_from_slice(b"null"),
        }
        finish_json_object(out, state);
        Ok(true)
    }

    pub fn encode(&self, mode: ContainerMode) -> Result<Vec<u8>, LengthOverflow> {
        let mut w = Writer::action(mode, self.variant())?;
        match self {
            Self::BatchModify { modifies, a } => {
                w.column("modifies", modifies.as_slice())?;
                if *a {
                    w.column("a", true)?;
                }
            }
            Self::Cancel { cancels, f } => {
                w.column("cancels", cancels.as_slice())?;
                if *f {
                    w.column("f", true)?;
                }
            }
            Self::CancelByCloid { cancels, f } => {
                w.column("cancels", cancels.as_slice())?;
                if *f {
                    w.column("f", true)?;
                }
            }
            Self::Modify { modification, a } => {
                w.column("oid", modification.oid)?;
                w.column("order", modification.order)?;
                if *a {
                    w.column("a", true)?;
                }
            }
            Self::Order {
                orders,
                grouping,
                builder,
            } => {
                w.column("orders", orders.as_slice())?;
                w.column("grouping", *grouping)?;
                if let Some(v) = builder {
                    w.column("builder", v)?;
                }
            }
            Self::TwapOrder { twap, details } => {
                w.column("twap", *twap)?;
                if let Some(v) = details {
                    w.column("details", *v)?;
                }
            }
            Self::TrailingStop {
                asset,
                is_buy,
                size,
                reduce_only,
                retracement,
                activation_px,
            } => {
                w.column("asset", *asset)?;
                w.column("isBuy", *is_buy)?;
                w.column("sz", *size)?;
                w.column("reduceOnly", *reduce_only)?;
                w.column("retracement", *retracement)?;
                w.column("activationPx", *activation_px)?;
            }
        }
        Ok(w.bytes)
    }

    /// Accept nested order aliases asset, isBuy, limitPx, sz, reduceOnly, orderType and cloid.
    /// Named signing bodies still require the writer's short key.
    pub fn decode(bytes: &'a [u8]) -> Option<Self> {
        let mut r = Reader::body(bytes, None);
        let index = r.header()?.0.index;
        r.order_aliases = Some(Vec::new());
        Self::read(index, &mut r, bytes)
    }

    pub(super) fn read(index: usize, r: &mut Reader<'a>, bytes: &[u8]) -> Option<Self> {
        let value = match index {
            2 => Self::BatchModify {
                modifies: r.field("modifies")?,
                a: !r.done() && r.field("a")?,
            },
            3 => Self::Cancel {
                cancels: r.field("cancels")?,
                f: !r.done() && r.field("f")?,
            },
            4 => Self::CancelByCloid {
                cancels: r.field("cancels")?,
                f: !r.done() && r.field("f")?,
            },
            12 => Self::Modify {
                modification: Modification {
                    oid: r.field("oid")?,
                    order: r.field("order")?,
                },
                a: !r.done() && r.field("a")?,
            },
            14 => Self::Order {
                orders: r.field("orders")?,
                grouping: r.field("grouping")?,
                builder: if r.done() {
                    None
                } else {
                    Some(r.field("builder")?)
                },
            },
            36 => Self::TwapOrder {
                twap: r.field("twap")?,
                details: if r.done() {
                    None
                } else {
                    Some(r.field("details")?)
                },
            },
            89 => Self::TrailingStop {
                asset: r.field("asset")?,
                is_buy: r.field("isBuy")?,
                size: r.field("sz")?,
                reduce_only: r.field("reduceOnly")?,
                retracement: r.field("retracement")?,
                activation_px: r.field("activationPx")?,
            },
            _ => return None,
        };
        if !r.done() {
            return None;
        }
        // Compare all bytes except the exact key spans consumed by the order reader.
        let encoded = value.encode(r.mode).ok()?;
        let mut canonical = encoded.as_slice();
        let mut input = bytes;
        if let Some(keys) = &r.order_aliases {
            for &(remaining, alias) in keys {
                let (short, long) = alias.spellings();
                let (prefix, key) = input.split_at_checked(input.len().checked_sub(remaining)?)?;
                canonical = canonical.strip_prefix(prefix)?.strip_prefix(short)?;
                input = key.strip_prefix(long)?;
            }
        }
        (canonical == input).then_some(value)
    }

    pub fn signing_digest(
        &self,
        context: &ActionContext,
        payload: Option<MultiSigPayload>,
    ) -> Result<[u8; 32], LengthOverflow> {
        let map = self.encode(ContainerMode::Map)?;
        let wrapped = payload.map(|v| v.encode_l1(&map));
        Ok(rmp_signable::signing_digest(
            context.chain,
            wrapped.as_deref().unwrap_or(&map),
            context.nonce,
            context.vault_address,
            context.expires_after,
        ))
    }
}
