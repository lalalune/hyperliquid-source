//! The custom margin tables of the HIP-3 markets, with the payload that the
//! registry leaves open. Raw 4 of the #115 deploy dispatcher `0x2c47660` adds
//! to them (RE-007-i3920-insert-margin-table).

use std::fmt;

use clearinghouse::margin_resolver::{CustomTables, Store, StoredTable};
use clearinghouse::margin_table_registration::{
    RawMarginTable, RawMarginTier, RegistrationError, insert_custom_table, seed_custom_tables,
    validate_margin_table,
};
use clearinghouse::margin_tiers::TierStorage;
use dex_registry::registry::tables::MarginTables;

/// One stored table (`0x469be20`): name, tiers with their deductions, and the
/// word that it takes over from the metadata (+0x58).
pub struct Table(pub StoredTable);

pub type Tables = MarginTables<Table>;

impl Table {
    /// The tiers as the action holds them.
    pub fn tiers(&self) -> Vec<RawMarginTier> {
        let tier = |(&lower_bound, row): (&u64, &clearinghouse::margin_tiers::TierRow)| {
            RawMarginTier {
                lower_bound,
                max_leverage: row.leverage,
            }
        };
        match &self.0.tiers {
            TierStorage::Flat(rows) => rows.iter().map(|(k, row)| tier((k, row))).collect(),
            TierStorage::Tree(rows) => rows.iter().map(tier).collect(),
        }
    }
}

impl fmt::Debug for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Table")
            .field(&self.0.name)
            .field(&self.tiers())
            .field(&self.0.metadata)
            .finish()
    }
}

fn wrap(tables: CustomTables) -> Tables {
    let table = |(id, table)| (id, Table(table));
    match tables {
        CustomTables::Flat(rows) => MarginTables::Flat(rows.into_iter().map(table).collect()),
        CustomTables::Tree(rows) => MarginTables::Tree(rows.into_iter().map(table).collect()),
    }
}

fn unwrap(tables: Tables) -> CustomTables {
    let table = |(id, Table(table))| (id, table);
    match tables {
        MarginTables::Flat(rows) => CustomTables::Flat(rows.into_iter().map(table).collect()),
        MarginTables::Tree(rows) => CustomTables::Tree(rows.into_iter().map(table).collect()),
    }
}

/// The tables in the order of their IDs.
pub fn rows(tables: &Tables) -> Vec<(u32, &Table)> {
    match tables {
        MarginTables::Flat(rows) => rows.iter().map(|(id, table)| (*id, table)).collect(),
        MarginTables::Tree(rows) => rows.iter().map(|(id, table)| (*id, table)).collect(),
    }
}

/// The store of a new DEX: table 50 only (`0x3c41b70`).
pub fn seed(word: u64) -> Tables {
    wrap(seed_custom_tables(word))
}

/// `0x469be20`, then `0x3c42880`: the table is checked first and then takes
/// the ID after the largest one. A refused table changes nothing.
pub fn insert(
    tables: &mut Tables,
    raw: RawMarginTable,
    word: u64,
) -> Result<(), RegistrationError> {
    let table = validate_margin_table(raw, word)?;
    let taken = std::mem::replace(tables, MarginTables::Flat(Default::default()));
    let mut store = Store {
        prefix: [0; 6],
        custom: unwrap(taken),
        unknown: 0,
        default_metadata: word,
    };
    let result = insert_custom_table(&mut store, table);
    *tables = wrap(store.custom);
    result
}
