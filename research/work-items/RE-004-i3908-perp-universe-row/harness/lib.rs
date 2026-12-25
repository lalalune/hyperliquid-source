//! Node #115 0x2f18430: one row of the perp universe reply, built from the asset, its token record and the dex.
//! Names are inferred; they follow the field order in which the node writes the row. MIT.

pub mod l1map {
    use std::collections::{BTreeMap, VecDeque};

    /// Sorted ring for few entries, B-tree for many.
    pub enum L1Map<K, V> {
        Small(VecDeque<(K, V)>),
        Large(BTreeMap<K, V>),
    }

    impl<K: Ord, V> L1Map<K, V> {
        #[inline]
        pub fn first(&self) -> Option<&V> {
            match self {
                L1Map::Small(ring) => ring.front().map(|(_, v)| v),
                L1Map::Large(tree) => tree.first_key_value().map(|(_, v)| v),
            }
        }
    }
}

pub mod dex {
    use crate::l1map::L1Map;
    use std::collections::{BTreeMap, BTreeSet};
    use std::num::{NonZeroI32, NonZeroU8};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Mode {
        A,
        B,
        C,
    }

    /// 12 bytes whose first word is never zero: the layout of a date and time without zone.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Time {
        pub date: NonZeroI32,
        pub secs: u32,
        pub frac: u32,
    }

    #[derive(Clone, Copy)]
    pub struct Fee {
        pub scale: f64,
        pub growth: Mode,
    }

    /// 32 bytes; absent is stored as 3 in `growth`.
    #[derive(Clone, Copy)]
    #[repr(C)]
    pub struct Setting {
        pub fee: Fee,
        pub changed: Option<Time>,
    }

    pub struct Tier {
        pub upper: Option<u64>,
        pub deduct: u64,
        pub leverage: NonZeroU8,
    }

    pub type Tiers = L1Map<u64, Tier>;

    #[repr(C)]
    pub struct Table<'a> {
        pub label: &'a str,
        pub tiers: &'a Tiers,
        pub code: u64,
    }

    /// Stand-in storage; only the total size is observed.
    #[repr(C)]
    pub struct Settings {
        pub rows: BTreeMap<u64, Setting>,
        pub pad: [u64; 39],
    }

    /// Only the offsets 0x378 (settings) and 0x4c8 (delisted assets) are observed.
    #[repr(C)]
    pub struct Dex {
        pub tables: BTreeMap<u32, Tiers>,
        pub pad: [u64; 108],
        pub settings: Settings,
        pub delisted: BTreeSet<u64>,
    }

    const _: () = {
        use std::mem::{offset_of, size_of};
        assert!(offset_of!(Dex, settings) == 0x378 && offset_of!(Dex, delisted) == 0x4c8);
        assert!(size_of::<Option<Setting>>() == 32 && offset_of!(Setting, changed) == 16);
        assert!(size_of::<Option<Time>>() == 12 && size_of::<(u64, Tier)>() == 40);
        assert!(offset_of!(Table, tiers) == 16);
    };
}

pub mod lookup {
    use crate::dex::{Dex, Setting, Settings, Table};

    impl Dex {
        /// Stand-in for 0x3c43150.
        #[inline(never)]
        pub fn table(&self, id: u32) -> Table<'_> {
            Table { label: "", tiers: &self.tables[&id], code: 0 }
        }
    }

    impl Settings {
        /// Stand-in for 0x449d7f0.
        #[inline(never)]
        pub fn get(&self, asset: u64) -> Option<Setting> {
            self.rows.get(&asset).copied()
        }
    }
}

pub mod row {
    use crate::dex::{Dex, Mode, Time};
    use std::num::NonZeroU8;

    pub struct Market {
        pub name: String,
        pub decimals: u8,
        pub table: u32,
        pub margin: Mode,
    }

    #[derive(Debug, PartialEq)]
    pub struct Row {
        pub name: String,
        pub decimals: u8,
        pub leverage: NonZeroU8,
        pub table: u32,
        pub isolated: bool,
        pub delisted: bool,
        pub margin: Mode,
        pub growth: Mode,
        pub changed: Option<Time>,
        pub scale: Option<f64>,
    }

    const NO_TIER: NonZeroU8 = NonZeroU8::new(3).unwrap();

    /// 0x2f18430.
    #[inline(never)]
    pub fn universe_row(asset: u64, market: Market, dex: &Dex) -> Row {
        let Market { decimals, name, table, margin } = market;
        let leverage = dex.table(table).tiers.first().map_or(NO_TIER, |tier| tier.leverage);
        let delisted = dex.delisted.contains(&asset);
        let setting = dex.settings.get(asset);
        let changed = setting.and_then(|s| s.changed);
        Row {
            name,
            decimals,
            leverage,
            table,
            isolated: matches!(margin, Mode::B | Mode::C),
            delisted,
            margin,
            growth: setting.map_or(Mode::B, |s| s.fee.growth),
            changed,
            scale: setting.map(|s| s.fee.scale),
        }
    }

    const _: () = {
        use std::mem::{offset_of as at, size_of};
        assert!(size_of::<Market>() == 32 && at!(Market, table) == 24 && at!(Market, margin) == 28 && at!(Market, decimals) == 29);
        assert!(size_of::<Row>() == 64 && at!(Row, scale) == 0 && at!(Row, name) == 16 && at!(Row, table) == 40);
        assert!(at!(Row, changed) == 44 && at!(Row, isolated) == 56 && at!(Row, delisted) == 57 && at!(Row, margin) == 58);
        assert!(at!(Row, growth) == 59 && at!(Row, leverage) == 60 && at!(Row, decimals) == 61);
    };
}
