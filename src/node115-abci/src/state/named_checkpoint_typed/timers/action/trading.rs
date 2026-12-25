//! Structured order and cancellation payloads in a delayed-action row.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Leverage(pub NonZeroU32);

impl Value for Leverage {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let n = Asset::read(c, byte)?.0;
        Ok(Self(NonZeroU32::new(n).ok_or(
            ScalarError::InvalidValue(Unexpected::Unsigned(0)),
        )?))
    }
}

impl Encode for Leverage {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        u64::from(self.0.get()).encode(w)
    }
}

/// Nonnegative order price or size in 1e-8 units. Restrict fractional values
/// to the tested range. #115 also accepts some larger decimal inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quantity(pub u64);

impl Quantity {
    const SCALE: u64 = 100_000_000;

    fn supported(self) -> bool {
        self.0 < 10_000_000_000_000_000
            || (self.0.is_multiple_of(Self::SCALE) && self.0 < i64::MAX as u64)
    }
}

impl Value for Quantity {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let text = text(c)?;
        let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
        let err = GuardError::UnknownVariant;
        if whole.is_empty()
            || frac.len() > 8
            || !whole
                .bytes()
                .chain(frac.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return Err(err);
        }
        let mut value = whole.parse::<u64>().map_err(|_| err)?;
        for b in frac.bytes().chain(std::iter::repeat(b'0')).take(8) {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(u64::from(b - b'0')))
                .ok_or(err)?;
        }
        let q = Self(value);
        if !q.supported() {
            return Err(err);
        }
        Ok(q)
    }
}

impl Encode for Quantity {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        if !self.supported() {
            return Err(());
        }
        let decimal = format!("{}.{:08}", self.0 / Self::SCALE, self.0 % Self::SCALE);
        w.text(decimal.trim_end_matches('0').trim_end_matches('.'))
    }
}

named_record!(Cancel {
    asset: Asset = "a",
    oid: u64 = "o",
});

named_record!(CancelByCloid {
    asset: Asset = "asset",
    cloid: Cloid = "cloid",
});

named_record!(Cross {
    liquidator_to_assets: Option<UserMap<BTreeSet<Asset>>> = "liquidator_to_assets",
});

named_record!(Isolated {
    asset: Asset = "asset",
});

operations!(LiquidateRequest {
    "Cross" => Cross(Cross),
    "Isolated" => Isolated(Isolated),
});

labels!(Tif {
    "Gtc" => Gtc,
    "Ioc" => Ioc,
    "Alo" => Alo,
    "FrontendMarket" => FrontendMarket,
    "LiquidationMarket" => LiquidationMarket,
});

labels!(Tpsl {
    "tp" => Tp,
    "sl" => Sl,
});

named_record!(
    /// The limit alternative holds an explicit tif field.
    Limit {
        tif: Tif = "tif",
    }
);

named_record!(Trigger {
    is_market: bool = "isMarket",
    trigger_px: Quantity = "triggerPx",
    tpsl: Tpsl = "tpsl",
});

operations!(OrderType {
    "limit" => Limit(Limit),
    "trigger" => Trigger(Trigger),
});

named_record!(Order {
    asset: Asset = "a",
    is_buy: bool = "b",
    limit_px: Quantity = "p",
    size: Quantity = "s",
    reduce_only: bool = "r",
    kind: OrderType = "t",
    cloid: Option<Cloid> = "c" or None,
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrderId {
    Oid(u64),
    Cloid(Cloid),
}

impl Value for OrderId {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        if c.bytes.get(c.at) == Some(&0xd9) {
            Cloid::read(c, byte).map(Self::Cloid)
        } else {
            u64::read(c, byte).map(Self::Oid)
        }
    }
}

impl Encode for OrderId {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Oid(n) => n.encode(w),
            Self::Cloid(c) => c.encode(w),
        }
    }
}

named_record!(Modify {
    oid: OrderId = "oid",
    order: Order = "order",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Grouping {
    Na,
    NormalTpsl,
    PositionTpsl,
    Priority(u32),
}

impl Value for Grouping {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            marker(c, 0x81)?;
            if text(c)? != "p" {
                return Err(GuardError::UnknownVariant);
            }
            let n = u64::read(c, None)?;
            if n > 100_000_000 {
                return Err(ScalarError::InvalidValue(Unexpected::Unsigned(n)).into());
            }
            return Ok(Self::Priority(n as u32));
        }
        match text(c)? {
            "na" => Ok(Self::Na),
            "normalTpsl" => Ok(Self::NormalTpsl),
            "positionTpsl" => Ok(Self::PositionTpsl),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for Grouping {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        match self {
            Self::Na => w.text("na"),
            Self::NormalTpsl => w.text("normalTpsl"),
            Self::PositionTpsl => w.text("positionTpsl"),
            Self::Priority(n) if *n <= 100_000_000 => w.record([("p", &u64::from(*n))]),
            Self::Priority(_) => Err(()),
        }
    }
}

named_record!(SubBuilder {
    b: User = "b",
    s: u64 = "s",
});

named_record!(OrderBuilderInfo {
    b: User = "b",
    f: u64 = "f",
    s: Vec<SubBuilder> = "s" or Vec::new(),
});

named_record!(Twap {
    asset: Asset = "a",
    is_buy: bool = "b",
    size: Quantity = "s",
    reduce_only: bool = "r",
    minutes: u64 = "m",
    randomize: bool = "t",
});

named_record!(TwapTrigger {
    p: String = "p",
    a: bool = "a",
});

named_record!(TwapDetails {
    t: Option<TwapTrigger> = "t",
    s: Option<String> = "s",
});

operations!(Retracement {
    "pct" => Pct(String),
    "px" => Px(String),
});
