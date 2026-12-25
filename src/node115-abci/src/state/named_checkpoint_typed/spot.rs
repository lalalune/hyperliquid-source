//! Named MessagePack order books. The Exchange slot 2 reader at 0x2fd864f
//! and both named writers (0x5480df2, 0x5481da2) use an array of books.
//! RE-009-node115-abci-spot-checkpoint exercises both directions offline.
//! The field captures the order data as written, without validating whether
//! the orders would form a consistent, tradable book.

use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroI64;

use node115_checkpoint_clock_text::time_producer::DateTime;

use super::super::state_guards::GuardError;
use super::super::state_records::{User, Value, refuse_byte};
use super::super::state_scalars::{Cursor, ScalarError, Token, Unexpected, refuse};
use super::super::state_trackers::{Px, Sz};
use super::exchange::{Keys, SeqMap, Side, named_record};
use super::locus::text;
use super::wire::{self, Encode, Writer};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Books(pub Vec<Book>);

impl Value for Books {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        Vec::read(c, byte).map(Self)
    }
}

impl Encode for Books {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        self.0.encode(w)
    }
}

named_record!(Book {
    halfs: [Half; 2] = "halfs",
    oid_to_key: SeqMap<u64, u64> = "oid_to_key",
    cloid_tracker: CloidTracker = "cloid_tracker",
    bod: BookOrders = "bod",
    asset: u64 = "asset",
    user_states: BTreeMap<User, BookUserState> = "user_states",
    last_trade_px: Px = "last_trade_px",
    total_sz: Sz = "total_sz",
});

named_record!(Half {
    levels: BTreeMap<LevelKey, Level> = "levels",
});

fn marker(c: &mut Cursor<'_>, expected: u8) -> Result<(), GuardError> {
    let got = c.take(1)?[0];
    if got != expected {
        return Err(ScalarError::Marker(got).into());
    }
    Ok(())
}

impl Value for [Half; 2] {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        marker(c, 0x92)?;
        Ok([Half::read(c, None)?, Half::read(c, None)?])
    }
}

/// Negative levels are preserved as signed keys. A price field such as
/// `last_trade_px` uses a different domain (the full nonzero u64 range).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LevelKey(pub NonZeroI64);

impl Value for LevelKey {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let (m, token) = c.token()?;
        let value = match token {
            Token::Signed(v) => v,
            Token::Unsigned(v) => {
                i64::try_from(v).map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(v)))?
            }
            _ => return Err(refuse(m, token).into()),
        };
        NonZeroI64::new(value)
            .map(Self)
            .ok_or_else(|| ScalarError::InvalidValue(Unexpected::Unsigned(0)).into())
    }
}

impl Encode for LevelKey {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        let v = self.0.get();
        match v {
            1.. => return (v as u64).encode(w),
            -32.. => w.0.push(v as u8),
            -128.. => w.0.extend_from_slice(&[0xd0, v as u8]),
            -32768.. => {
                w.0.push(0xd1);
                w.0.extend_from_slice(&(v as i16).to_be_bytes());
            }
            -2147483648.. => {
                w.0.push(0xd2);
                w.0.extend_from_slice(&(v as i32).to_be_bytes());
            }
            _ => {
                w.0.push(0xd3);
                w.0.extend_from_slice(&v.to_be_bytes());
            }
        }
        Ok(())
    }
}

named_record!(Level {
    first: Option<u64> = "f" or None,
    last: Option<u64> = "l" or None,
    priorities: BTreeMap<PriorityKey, u64> = "p" or BTreeMap::new(),
    queue: Vec<PriorityEntry> = "q" or Vec::new(),
    z: Option<u64> = "z" or None,
    summary: LevelSummary = "s",
});

named_record!(LevelSummary {
    size: Sz = "s",
    count: u64 = "n",
});

named_record!(PriorityEntry {
    time: DateTime = "t",
    key: PriorityKey = "k",
});

named_record!(PriorityKey {
    rate: PriorityRate = "r",
    oid: u64 = "o",
});

// The levels writer walks highest rate first, then lowest order id.
impl Ord for PriorityKey {
    fn cmp(&self, other: &Self) -> Ordering {
        (Reverse(self.rate), self.oid).cmp(&(Reverse(other.rate), other.oid))
    }
}

impl PartialOrd for PriorityKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PriorityRate(pub u32);

impl Value for PriorityRate {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        let v = u64::read(c, byte)?;
        u32::try_from(v)
            .map(Self)
            .map_err(|_| ScalarError::InvalidValue(Unexpected::Unsigned(v)).into())
    }
}

impl Encode for PriorityRate {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        u64::from(self.0).encode(w)
    }
}

named_record!(CloidTracker {
    user_trackers: SeqMap<UserCloidTracker> = "user_trackers",
});

named_record!(UserCloidTracker {
    oid_to_cloid: SeqMap<Cloid, u64> = "o",
    cloid_to_oid: SeqMap<u64, Cloid> = "c",
});

/// The 16-byte client id has 32 lowercase hex digits after `0x`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Cloid(pub [u8; 16]);

impl Value for Cloid {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let src = text(c)?.as_bytes();
        if src.len() != 34 || !src.starts_with(b"0x") {
            return Err(GuardError::HexLength);
        }
        let mut data = [0; 16];
        for (i, &b) in src[2..].iter().enumerate() {
            let nibble = match b {
                b'0'..=b'9' => b - b'0',
                b'a'..=b'f' => b - b'a' + 10,
                _ => return Err(GuardError::HexChar(char::from(b), i)),
            };
            data[i / 2] = (data[i / 2] << 4) | nibble;
        }
        Ok(Self(data))
    }
}

impl Encode for Cloid {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        const HEX: &[u8] = b"0123456789abcdef";
        w.0.extend_from_slice(&[0xd9, 34, b'0', b'x']);
        for b in self.0 {
            w.0.push(HEX[usize::from(b >> 4)]);
            w.0.push(HEX[usize::from(b & 15)]);
        }
        Ok(())
    }
}

// Each variant occupies precisely one map entry. The key spelling is
// significant, particularly 's' for a fixed trigger and 't' for trailing.
macro_rules! tagged {
    ($(#[$attr:meta])* $name:ident { $($variant:ident($ty:ty) = $key:literal,)+ }) => {
        $(#[$attr])*
        #[derive(Clone, Debug, Eq, PartialEq)]
        pub enum $name {
            $($variant($ty),)+
        }
        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                marker(c, 0x81)?;
                match text(c)? {
                    $($key => <$ty>::read(c, None).map(Self::$variant),)+
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                match self {
                    $(Self::$variant(value) => w.record([($key, value)]),)+
                }
            }
        }
    };
}

named_record!(BookOrders {
    entries: Vec<Entry> = "e",
    len: u64 = "l",
    next: u64 = "n",
});

tagged!(
    #[expect(clippy::large_enum_variant, reason = "the slab stores its occupied records inline")]
    Entry {
        Vacant(u64) = "v",
        Occupied(BookOrder) = "o",
    }
);

named_record!(BookOrder {
    prev_key: Option<u64> = "p" or None,
    next_key: Option<u64> = "n" or None,
    is_position_tpsl: bool = "i" or false,
    resting_sz: Sz = "r" or Sz(0),
    orig_sz: Sz = "O" or Sz(0),
    priority_rate: Option<PriorityRate> = "P" or None,
    user: User = "u",
    tif: Option<Tif> = "t",
    core: OrderCore = "c",
    oid: u64 = "o",
});

named_record!(OrderCore {
    timestamp: u64 = "t" or 0,
    sz: Option<Sz> = "S" or None,
    reduce_only: bool = "r" or false,
    relationships: Relationships = "R" or Relationships::default(),
    description: Description = "d" or Description::Limit,
    cloid: Option<Cloid> = "c" or None,
    builder: Option<Builder> = "b" or None,
    side: Side = "s",
    limit_px: Px = "l",
});

named_record!(
    #[derive(Default)]
    Relationships {
        children: Vec<u64> = "c" or Vec::new(),
        parent: Option<u64> = "p" or None,
        sibling: Option<u64> = "s" or None,
    }
);

named_record!(Builder {
    builder: User = "b",
    fee: u64 = "f",
    shares: Vec<BuilderShare> = "s" or Vec::new(),
});

named_record!(BuilderShare {
    builder: User = "b",
    share: u64 = "s",
});

macro_rules! text_tags {
    ($name:ident { $($variant:ident = $key:literal,)+ }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $name {
            $($variant,)+
        }
        impl Value for $name {
            fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
                refuse_byte::<Self>(byte)?;
                match text(c)? {
                    $($key => Ok(Self::$variant),)+
                    _ => Err(GuardError::UnknownVariant),
                }
            }
        }
        impl Encode for $name {
            fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
                w.text(match self {
                    $(Self::$variant => $key,)+
                })
            }
        }
    };
}

text_tags!(Tif {
    Alo = "Alo",
    Ioc = "Ioc",
    Gtc = "Gtc",
    FrontendMarket = "FrontendMarket",
    LiquidationMarket = "LiquidationMarket",
});

text_tags!(TpSl {
    TakeProfit = "tp",
    StopLoss = "sl",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Description {
    Limit,
    Market,
    TakeProfitMarket,
    TakeProfitLimit,
    StopMarket,
    StopLimit,
    CloseForVaultWithdrawal,
    SpotDustConversion,
    BorrowLendLiquidation,
    TwapSlice(u64),
    TrailingStopMarket,
}

impl Value for Description {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        if c.bytes.get(c.at) == Some(&0x81) {
            c.at += 1;
            if text(c)? != "w" {
                return Err(GuardError::UnknownVariant);
            }
            return u64::read(c, None).map(Self::TwapSlice);
        }
        match text(c)? {
            "m" => Ok(Self::Market),
            "T" => Ok(Self::TakeProfitMarket),
            "t" => Ok(Self::TakeProfitLimit),
            "S" => Ok(Self::StopMarket),
            "s" => Ok(Self::StopLimit),
            "v" => Ok(Self::CloseForVaultWithdrawal),
            "d" => Ok(Self::SpotDustConversion),
            "b" => Ok(Self::BorrowLendLiquidation),
            "z" => Ok(Self::TrailingStopMarket),
            _ => Err(GuardError::UnknownVariant),
        }
    }
}

impl Encode for Description {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.text(match self {
            // The limit default is always suppressed by OrderCore.
            Self::Limit => return Err(()),
            Self::Market => "m",
            Self::TakeProfitMarket => "T",
            Self::TakeProfitLimit => "t",
            Self::StopMarket => "S",
            Self::StopLimit => "s",
            Self::CloseForVaultWithdrawal => "v",
            Self::SpotDustConversion => "d",
            Self::BorrowLendLiquidation => "b",
            Self::TwapSlice(id) => return w.record([("w", id)]),
            Self::TrailingStopMarket => "z",
        })
    }
}

tagged!(Untriggered {
    Trigger(TriggerOrder) = "s",
    Trailing(TrailingStop) = "t",
});

named_record!(TriggerOrder {
    core: OrderCore = "c",
    trigger: Trigger = "t",
});

named_record!(Trigger {
    is_market: bool = "m" or false,
    trigger_px: Px = "p",
    tpsl: TpSl = "t",
});

named_record!(TrailingStop {
    a: Option<Px> = "a" or None,
    b: Option<Px> = "b" or None,
    core: OrderCore = "c",
    retrace: Retrace = "r",
});

tagged!(Retrace {
    Pct(u64) = "Pct",
    Px(Px) = "Px",
});

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookUserState {
    pub book_order_keys: BTreeSet<u64>,
    pub reduce_only_oids: Vec<u64>,
    pub untriggered: BTreeMap<u64, Untriggered>,
}

impl BookUserState {
    /// The named writer emits a second map under 'u'. It contains only
    /// the fixed triggers in 'U', in order, without their variant wrapper.
    fn triggers(&self) -> impl Iterator<Item = (&u64, &TriggerOrder)> {
        self.untriggered
            .iter()
            .filter_map(|(id, order)| match order {
                Untriggered::Trigger(t) => Some((id, t)),
                Untriggered::Trailing(_) => None,
            })
    }
}

impl Value for BookUserState {
    fn read(c: &mut Cursor<'_>, byte: Option<u8>) -> Result<Self, GuardError> {
        refuse_byte::<Self>(byte)?;
        let mut keys = Keys::start(c)?;
        let result = Self {
            book_order_keys: keys.take(c, "b")?.ok_or(GuardError::MissingField("b"))?,
            reduce_only_oids: keys.take(c, "r")?.ok_or(GuardError::MissingField("r"))?,
            untriggered: keys.take(c, "U")?.ok_or(GuardError::MissingField("U"))?,
        };
        let legacy = keys
            .take::<BTreeMap<u64, TriggerOrder>>(c, "u")?
            .ok_or(GuardError::MissingField("u"))?;
        if keys.left != 0 || !legacy.iter().eq(result.triggers()) {
            return Err(GuardError::UnknownVariant);
        }
        Ok(result)
    }
}

impl Encode for BookUserState {
    fn encode(&self, w: &mut Writer<'_>) -> wire::Result {
        w.map(4)?;
        w.text("b")?;
        self.book_order_keys.encode(w)?;
        w.text("r")?;
        self.reduce_only_oids.encode(w)?;
        w.text("U")?;
        self.untriggered.encode(w)?;
        w.text("u")?;
        w.array(self.triggers().count())?;
        for (id, trigger) in self.triggers() {
            w.array(2)?;
            id.encode(w)?;
            trigger.encode(w)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($file:literal) => {
            include_bytes!(concat!(
                "../../../../../research/work-items/RE-009-node115-abci-spot-checkpoint/",
                $file
            ))
        };
    }

    const POPULATED: &[u8] = fixture!("populated-2.rmp");
    const ALTERNATE: &[u8] = fixture!("alternate-2.rmp");
    const VARIANTS: &[u8] = fixture!("variants-2.rmp");
    const SIGNED: &[u8] = fixture!("signed-2.rmp");
    const EMPTY: &[u8] = fixture!("empty-2.rmp");

    fn canonical(bytes: &[u8]) -> Option<Books> {
        let mut c = Cursor { bytes, at: 0 };
        let books = Books::read(&mut c, None).ok()?;
        if c.at != bytes.len() {
            return None;
        }
        let mut out = Vec::new();
        books.encode(&mut Writer(&mut out)).ok()?;
        (out == bytes).then_some(books)
    }

    fn hex(s: &str) -> Vec<u8> {
        assert!(s.len().is_multiple_of(2));
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn replace(src: &[u8], from: &[u8], to: &[u8]) -> Vec<u8> {
        let i = src
            .windows(from.len())
            .position(|part| part == from)
            .unwrap();
        [&src[..i], to, &src[i + from.len()..]].concat()
    }

    #[test]
    fn both_named_writers_and_reader_controls() {
        let files = [POPULATED, ALTERNATE, VARIANTS, SIGNED, EMPTY];
        let mut n = 0;
        for table in [&fixture!("replay.tsv")[..], &fixture!("additional.tsv")[..]] {
            for line in std::str::from_utf8(table).unwrap().lines().skip(1) {
                let row: Vec<_> = line.split('\t').collect();
                assert_eq!(&row[1..4], &["exchange", "2", "spot_books"]);
                let bytes = hex(row[5]);
                if n < files.len() {
                    assert_eq!(bytes, files[n]);
                }
                let mut cursor = Cursor {
                    bytes: &bytes,
                    at: 0,
                };
                let value = Books::read(&mut cursor, None).unwrap();
                assert_eq!(cursor.at, bytes.len());
                let mut out = Vec::new();
                value.encode(&mut Writer(&mut out)).unwrap();
                assert_eq!(out, bytes, "{}", row[0]);
                if row[0] != "empty" {
                    assert!(canonical(&hex(row[4])).is_none());
                }
                assert!(canonical(&hex(row[6])).is_none());
                n += 1;
            }
        }
        assert_eq!(n, 6);
        let mut rejected = 0;
        for line in std::str::from_utf8(fixture!("refused.tsv"))
            .unwrap()
            .lines()
            .skip(1)
        {
            let row: Vec<_> = line.split('\t').collect();
            assert!(canonical(&hex(row[1])).is_none(), "{}", row[0]);
            rejected += 1;
        }
        assert_eq!(rejected, 19);
    }

    #[test]
    fn book_ordering_and_user_projection() {
        let books = canonical(POPULATED).unwrap();
        let book = &books.0[0];
        assert_eq!(book.asset, 256);
        assert_eq!(book.oid_to_key.0, [(9, 0), (2, 1)]);
        let clients = &book.cloid_tracker.user_trackers.0;
        assert_eq!(clients[0].0, User([4; 20]));
        assert_eq!(clients[1].0, User([1; 20]));
        assert_eq!(clients[0].1.oid_to_cloid.0[0].0, 9);
        let ids = &clients[0].1.cloid_to_oid.0;
        assert_eq!(ids[0].0, Cloid(std::array::from_fn(|i| 0xa1 + i as u8)));
        assert_eq!(ids[0].1, 9);
        let level = &book.halfs[0].levels[&LevelKey(NonZeroI64::new(-2).unwrap())];
        let priorities: Vec<_> = level
            .priorities
            .iter()
            .map(|(k, &v)| (k.rate.0, k.oid, v))
            .collect();
        assert_eq!(priorities, [(4, 6, 0), (3, 2, 2), (3, 9, 1)]);
        assert_eq!(level.queue[0].key.oid, 6);
        assert_eq!(level.queue[1].key.oid, 9);
        let user = &book.user_states[&User([4; 20])];
        assert_eq!(user.book_order_keys, BTreeSet::from([1, 2, 3]));
        assert_eq!(user.reduce_only_oids, [2, 3, 2]);
        assert_eq!(
            user.triggers().map(|(id, _)| *id).collect::<Vec<_>>(),
            [3, 9]
        );
        assert!(matches!(
            user.untriggered[&6],
            Untriggered::Trailing(TrailingStop {
                retrace: Retrace::Pct(13),
                ..
            })
        ));
        assert!(matches!(
            user.untriggered[&4],
            Untriggered::Trailing(TrailingStop {
                retrace: Retrace::Px(_),
                a: None,
                b: None,
                ..
            })
        ));
        let Entry::Occupied(order) = &book.bod.entries[0] else {
            panic!()
        };
        assert_eq!(order.priority_rate, Some(PriorityRate(u32::MAX)));
        assert_eq!(order.core.description, Description::TwapSlice(u64::MAX));
        assert_eq!(order.core.builder.as_ref().unwrap().shares[0].share, 17);
        assert_eq!(order.core.relationships.children, [2, 1]);
        assert_eq!(book.bod.entries[2], Entry::Vacant(9));
    }

    #[test]
    fn order_descriptions_tif_and_integer_domains() {
        let books = canonical(VARIANTS).unwrap();
        let descriptions = [
            Description::Limit,
            Description::Market,
            Description::TakeProfitMarket,
            Description::TakeProfitLimit,
            Description::StopMarket,
            Description::StopLimit,
            Description::CloseForVaultWithdrawal,
            Description::SpotDustConversion,
            Description::BorrowLendLiquidation,
            Description::TwapSlice(10),
            Description::TrailingStopMarket,
        ];
        let tif = [
            Tif::Alo,
            Tif::Ioc,
            Tif::Gtc,
            Tif::FrontendMarket,
            Tif::LiquidationMarket,
        ];
        for (i, expected) in descriptions.into_iter().enumerate() {
            let Entry::Occupied(order) = &books.0[0].bod.entries[i] else {
                panic!()
            };
            assert_eq!(order.core.description, expected);
            assert_eq!(order.tif, Some(tif[i % 5]));
        }
        let signed = canonical(SIGNED).unwrap();
        let levels = &signed.0[0].halfs[0].levels;
        assert_eq!(levels.keys().next().unwrap().0.get(), i64::MIN);
        assert_eq!(levels.keys().next_back().unwrap().0.get(), i64::MAX);
        let alternate = canonical(ALTERNATE).unwrap();
        assert_eq!(alternate.0.len(), 2);
        assert_eq!(alternate.0[0].last_trade_px.0.get(), u64::MAX);
        assert_eq!(alternate.0[1].total_sz, Sz(u64::MAX));
        assert_eq!(alternate.0[1].asset, u64::MAX);
        let Entry::Occupied(order) = &alternate.0[0].bod.entries[0] else {
            panic!()
        };
        assert_eq!(order.priority_rate, Some(PriorityRate(0)));
        assert_eq!(order.core.sz, Some(Sz(0)));
        assert_eq!(order.core.relationships.parent, Some(0));
        assert!(canonical(EMPTY).unwrap().0.is_empty());
    }

    #[test]
    fn edits_recompute_client_and_legacy_data() {
        let mut books = canonical(POPULATED).unwrap();
        let user = books.0[0].user_states.get_mut(&User([4; 20])).unwrap();
        let Untriggered::Trigger(order) = user.untriggered.get_mut(&9).unwrap() else {
            panic!()
        };
        order.trigger.tpsl = TpSl::TakeProfit;
        let mut out = Vec::new();
        books.encode(&mut Writer(&mut out)).unwrap();
        let expected = replace(POPULATED, b"\xa2sl", b"\xa2tp");
        // Corrupting one copy leaves a syntactically valid but inconsistent map.
        assert!(canonical(&expected).is_none());
        assert_eq!(out, replace(&expected, b"\xa2sl", b"\xa2tp"));
        assert_eq!(canonical(&out), Some(books.clone()));
        books.0[0].oid_to_key.0.push((9, 3));
        assert!(books.encode(&mut Writer(&mut Vec::new())).is_err());
        books.0[0].oid_to_key.0.pop();
        books.0[0].cloid_tracker.user_trackers.0[0]
            .1
            .cloid_to_oid
            .0
            .push((Cloid(std::array::from_fn(|i| 0xa1 + i as u8)), 99));
        assert!(books.encode(&mut Writer(&mut Vec::new())).is_err());
    }

    #[test]
    fn malformed_and_noncanonical_values_fail_closed() {
        for bad in [
            replace(
                POPULATED,
                b"\xa5asset\xcd\x01\x00",
                b"\xa5asset\xce\x00\x00\x01\x00",
            ),
            replace(POPULATED, b"\xa2sl", b"\xa2xx"),
            replace(POPULATED, b"0xa1a2", b"0xA1a2"),
            replace(
                POPULATED,
                b"\xa1r\x93\x02\x03\x02",
                b"\xa1r\x93\x02\x03\xc0",
            ),
            replace(
                POPULATED,
                b"\xa1b\x93\x01\x02\x03",
                b"\xa1b\x93\x03\x02\x01",
            ),
            replace(POPULATED, b"\xa1v\x09", b"\xa1x\x09"),
            replace(POPULATED, b"\xa5halfs\x92", b"\xa5halfs\x91"),
            replace(POPULATED, b"\xa1t\xc0", b"\xa1t\xc3"),
            replace(
                POPULATED,
                b"\xa1P\xce\xff\xff\xff\xff",
                b"\xa1P\xcf\0\0\0\x01\0\0\0\0",
            ),
            replace(POPULATED, b"\x91\x88", b"\x91\x89"),
            replace(POPULATED, b"\x91\x88", b"\x91\x87"),
            [POPULATED, &[0]].concat(),
            vec![0xdd, 0xff, 0xff, 0xff, 0xff],
        ] {
            assert!(canonical(&bad).is_none());
        }
        for i in 0..POPULATED.len() {
            assert!(canonical(&POPULATED[..i]).is_none(), "prefix {i}");
        }
    }
}
