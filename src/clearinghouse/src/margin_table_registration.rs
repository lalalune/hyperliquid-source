//! Margin-table registration in #115: the `RawMarginTable` validator at
//! `0x469be20..0x469c4f4`, the custom-table insert at `0x3c42880..0x3c43141`
//! that stores the validator's Ok payload, and the seed at
//! `0x3c41b70..0x3c41fcf`.
//!
//! Evidence: `research/work-items/RE-007-node115-margin-table-registration/`.
//! Its `verify.py` binds every `pub const` below to the target immediate or
//! message bytes it names. Observed: the check order, the error tags and
//! their Display text, the `maxLeverage` field name, the tier and table
//! layouts and the ID rule. Inferred: the names `RawMarginTable`,
//! `description`, `margin_tiers`, `upper bound` and `deduction`.
//!
//! Every table this path stores has a first key of 0 and nonzero leverage
//! bytes of at most 50 that strictly decrease. The seed table (ID 50) is a
//! copy of built-in row set 50. Built-in ID 0 is the only empty table that
//! the resolver can return.

use crate::margin_resolver::{lookup, CustomTables, Store, StoredTable, BUILTINS};
use crate::margin_tiers::{TierRow, TierStorage};
use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::num::NonZeroU8;

/// `cmp rbp, 0xfb` / `jb` at 0x469be47 on the description's byte length.
pub const MAX_DESCRIPTION_LEN: usize = 250;
/// `cmp r13, 4` / `jb` at 0x469beaa on the tier count.
pub const MAX_TIERS: usize = 3;
/// A bound at or above this value fails as an input number (tag 0x154).
pub const NTL_INPUT_LIMIT: u64 = 0x0CCC_CCCC_CCCC_CCCC;
/// Bounds after the first may not exceed this value (0x38d7ea4c68000).
pub const MAX_LOWER_BOUND: u64 = 1_000_000_000_000_000;
/// `cmp ..., 0x33` / `jae` at 0x469bf50 (first tier) and 0x469c1bf (later tiers).
pub const MAX_TIER_LEVERAGE: u8 = 50;
/// The insert rejects a custom map that already holds more than 99 tables.
pub const MAX_CUSTOM_TABLES: usize = 100;
/// The seed's key. New IDs must exceed it, and the resolver sends IDs from
/// here upward to the custom map.
pub const SEED_TABLE_ID: u32 = 50;
/// A tree-backed map shorter than this is flattened before an insert.
pub const TREE_TO_FLAT_LEN: usize = 32;
/// A flat map at least this long becomes a tree when a missing key arrives.
pub const FLAT_TO_TREE_LEN: usize = 64;

pub const EMPTY_TIERS: &str = "empty tiers";
pub const FIRST_BOUND_NOT_ZERO: &str = "lower bound should start at 0";
pub const MAX_NOT_DECREASING: &str = "max leverage should decrease for each tier";
pub const BOUND_NOT_INCREASING: &str = "lower bound should increase for each tier";
pub const NTL_BOUND_TOO_LARGE: &str = "ntl bound too large";

/// One wire tier: 16 bytes, lower bound at +0 and the leverage byte at +8.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawMarginTier {
    pub lower_bound: u64,
    pub max_leverage: NonZeroU8,
}

/// The validator's input: the description `String` at +0 and the tiers
/// `Vec` at +0x18. Both are consumed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawMarginTable {
    pub description: String,
    pub margin_tiers: Vec<RawMarginTier>,
}

/// `maxLeverage` integer decoding at 0x1e23ec0. Unsigned and signed JSON
/// integers are accepted only in 1..=255. Every other integer is an invalid
/// value against the expectation "a nonzero u8". Floats are rejected
/// separately and are not modelled.
pub fn decode_max_leverage(value: u64) -> Option<NonZeroU8> {
    u8::try_from(value).ok().and_then(NonZeroU8::new)
}

/// The signed arm of the same decoder.
pub fn decode_max_leverage_signed(value: i64) -> Option<NonZeroU8> {
    u8::try_from(value).ok().and_then(NonZeroU8::new)
}

/// Results with their native error tags. Payloads are the words the target
/// writes for each tag. Each Display text is the target's Display text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistrationError {
    /// The rejected leverage byte.
    MaxLeverageTooBig(u8),
    /// The rejected bound.
    InvalidInputNumber(u64),
    /// The rejected tier count.
    InvalidInputLength(usize),
    /// One of the five static reasons above.
    InvalidNewMarginTable(&'static str),
    /// The rejected description length in bytes.
    DescriptionTooLong(usize),
    InvalidMarginTableId,
    TooManyMarginTables,
}

impl RegistrationError {
    pub const fn tag(&self) -> u16 {
        match self {
            Self::MaxLeverageTooBig(_) => 0x42,
            Self::InvalidInputNumber(_) => 0x154,
            Self::InvalidInputLength(_) => 0x158,
            Self::InvalidNewMarginTable(_) => 0x16b,
            Self::DescriptionTooLong(_) => 0x16c,
            Self::InvalidMarginTableId => 0x16d,
            Self::TooManyMarginTables => 0x17b,
        }
    }
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MaxLeverageTooBig(_) => f.write_str("Max leverage too big."),
            Self::InvalidInputNumber(_) => f.write_str("Invalid input number"),
            Self::InvalidInputLength(_) => f.write_str("Invalid input length"),
            // 0x46f1d97 formats the reason through `Formatter::pad` (0x167fa70).
            Self::InvalidNewMarginTable(reason) => write!(f, "Invalid new margin table: {reason}"),
            Self::DescriptionTooLong(_) => f.write_str("Margin table description too long"),
            Self::InvalidMarginTableId => f.write_str("Invalid margin table id"),
            Self::TooManyMarginTables => f.write_str("Exceeded max number of margin tables."),
        }
    }
}

impl std::error::Error for RegistrationError {}

fn input_number(bound: u64) -> Result<(), RegistrationError> {
    if bound >= NTL_INPUT_LIMIT {
        return Err(RegistrationError::InvalidInputNumber(bound));
    }
    Ok(())
}

/// The checks on every bound after the first, run once before that tier's
/// own loop iteration (0x469c03d..0x469c05e and 0x469c258..0x469c27d).
fn later_bound(bound: u64) -> Result<(), RegistrationError> {
    input_number(bound)?;
    if bound > MAX_LOWER_BOUND {
        return Err(RegistrationError::InvalidNewMarginTable(
            NTL_BOUND_TOO_LARGE,
        ));
    }
    Ok(())
}

fn tier_leverage(leverage: NonZeroU8) -> Result<(), RegistrationError> {
    if leverage.get() > MAX_TIER_LEVERAGE {
        return Err(RegistrationError::MaxLeverageTooBig(leverage.get()));
    }
    Ok(())
}

/// `c + lb / (2 * max) - lb / (2 * previous_max)` (0x469c1dc..0x469c249).
/// A carry or a borrow calls the diagnostic at 0x4524e40
/// (l1/src/qtys/impl_ntl.rs:26:1) and saturates. The diagnostic itself is
/// not modelled. A validated table cannot reach either branch, because
/// floor division by the smaller divisor is never smaller.
pub fn next_deduction(
    previous: u64,
    lower_bound: u64,
    max_leverage: NonZeroU8,
    previous_max: NonZeroU8,
) -> u64 {
    let added = lower_bound / (2 * u64::from(max_leverage.get()));
    let removed = lower_bound / (2 * u64::from(previous_max.get()));
    previous.saturating_add(added).saturating_sub(removed)
}

struct Pending {
    lower_bound: u64,
    max_leverage: NonZeroU8,
    deduction: u64,
}

impl Pending {
    /// The 32-byte value inserted at the row's key. Word 0 is the upper bound's
    /// Option tag and word 1 its value. For `None`, the target leaves word 1
    /// stale. This model writes 0.
    fn row(&self, upper_bound: Option<u64>) -> TierRow {
        TierRow {
            prefix: upper_bound.map_or([0, 0], |bound| [1, bound]),
            deduction: self.deduction,
            leverage: self.max_leverage,
        }
    }
}

/// The flat path of the tier-map insert at 0x3cdd240: a binary search over
/// 40-byte entries, then an insert at the search position. The validator
/// inserts at most three strictly increasing keys into a new empty map,
/// so the map stays flat and every insert appends.
fn insert_tier(rows: &mut VecDeque<(u64, TierRow)>, key: u64, row: TierRow) {
    match rows.binary_search_by_key(&key, |(k, _)| *k) {
        Ok(index) => rows[index].1 = row,
        Err(index) => rows.insert(index, (key, row)),
    }
}

/// The validator at 0x469be20. `metadata` is its third argument. The Ok
/// payload is the stored table: name, tier map and metadata at +0, +0x18
/// and +0x38.
pub fn validate_margin_table(
    raw: RawMarginTable,
    metadata: u64,
) -> Result<StoredTable, RegistrationError> {
    let RawMarginTable {
        description,
        margin_tiers,
    } = raw;
    if description.len() > MAX_DESCRIPTION_LEN {
        return Err(RegistrationError::DescriptionTooLong(description.len()));
    }
    if margin_tiers.len() > MAX_TIERS {
        return Err(RegistrationError::InvalidInputLength(margin_tiers.len()));
    }
    let Some((first, rest)) = margin_tiers.split_first() else {
        return Err(RegistrationError::InvalidNewMarginTable(EMPTY_TIERS));
    };
    input_number(first.lower_bound)?;
    if first.lower_bound != 0 {
        return Err(RegistrationError::InvalidNewMarginTable(
            FIRST_BOUND_NOT_ZERO,
        ));
    }
    tier_leverage(first.max_leverage)?;
    if let Some(second) = rest.first() {
        later_bound(second.lower_bound)?;
    }
    let mut rows = VecDeque::new();
    let mut previous = Pending {
        lower_bound: first.lower_bound,
        max_leverage: first.max_leverage,
        deduction: 0,
    };
    for (index, tier) in rest.iter().enumerate() {
        input_number(tier.lower_bound)?;
        tier_leverage(tier.max_leverage)?;
        if tier.max_leverage >= previous.max_leverage {
            return Err(RegistrationError::InvalidNewMarginTable(MAX_NOT_DECREASING));
        }
        let deduction = next_deduction(
            previous.deduction,
            tier.lower_bound,
            tier.max_leverage,
            previous.max_leverage,
        );
        if let Some(next) = rest.get(index + 1) {
            later_bound(next.lower_bound)?;
        }
        if previous.lower_bound >= tier.lower_bound {
            return Err(RegistrationError::InvalidNewMarginTable(
                BOUND_NOT_INCREASING,
            ));
        }
        insert_tier(
            &mut rows,
            previous.lower_bound,
            previous.row(Some(tier.lower_bound)),
        );
        previous = Pending {
            lower_bound: tier.lower_bound,
            max_leverage: tier.max_leverage,
            deduction,
        };
    }
    insert_tier(&mut rows, previous.lower_bound, previous.row(None));
    Ok(StoredTable {
        name: description,
        tiers: TierStorage::Flat(rows),
        metadata,
    })
}

/// The custom-table insert at 0x3c42880. The table takes the ID one above the
/// largest stored ID. No ID is returned.
pub fn insert_custom_table(store: &mut Store, table: StoredTable) -> Result<(), RegistrationError> {
    let (len, last) = match &store.custom {
        CustomTables::Flat(rows) => (rows.len(), rows.back().map(|(id, _)| *id)),
        CustomTables::Tree(tree) => (tree.len(), tree.last_key_value().map(|(id, _)| *id)),
    };
    if len >= MAX_CUSTOM_TABLES {
        return Err(RegistrationError::TooManyMarginTables);
    }
    let id = last
        .ok_or(RegistrationError::InvalidMarginTableId)?
        .wrapping_add(1);
    if id <= SEED_TABLE_ID {
        return Err(RegistrationError::InvalidMarginTableId);
    }
    if let CustomTables::Tree(tree) = &mut store.custom {
        if tree.len() < TREE_TO_FLAT_LEN {
            let tree = std::mem::take(tree);
            store.custom = CustomTables::Flat(tree.into_iter().collect());
        }
    }
    match &mut store.custom {
        CustomTables::Flat(rows) => {
            let Err(index) = lookup(rows, &id) else {
                unreachable!("ID {id} exceeds every stored ID");
            };
            if rows.len() >= FLAT_TO_TREE_LEN {
                let mut tree: BTreeMap<u32, StoredTable> =
                    std::mem::take(rows).into_iter().collect();
                tree.insert(id, table);
                store.custom = CustomTables::Tree(tree);
            } else {
                rows.insert(index, (id, table));
            }
        }
        CustomTables::Tree(tree) => {
            tree.insert(id, table);
        }
    }
    Ok(())
}

fn copy_tiers(tiers: &TierStorage) -> TierStorage {
    let copy = |row: &TierRow| TierRow {
        prefix: row.prefix,
        deduction: row.deduction,
        leverage: row.leverage,
    };
    match tiers {
        TierStorage::Flat(rows) => {
            TierStorage::Flat(rows.iter().map(|(k, r)| (*k, copy(r))).collect())
        }
        TierStorage::Tree(tree) => {
            TierStorage::Tree(tree.iter().map(|(k, r)| (*k, copy(r))).collect())
        }
    }
}

/// The custom map built by 0x3c41b70. ID 50 holds an owned copy (made by
/// 0x38b4cb0) of the borrowed view {name "", built-in row set 50, metadata}.
/// A single entry is stored flat.
pub fn seed_custom_tables(metadata: u64) -> CustomTables {
    let table = StoredTable {
        name: String::new(),
        tiers: copy_tiers(&BUILTINS[SEED_TABLE_ID as usize]),
        metadata,
    };
    CustomTables::Flat(VecDeque::from([(SEED_TABLE_ID, table)]))
}

/// One registration site: the validator, then the insert on Ok. Sites
/// 0x28cf6c4, 0x538ece8 and 0x5399b08 pass metadata 0 with the store
/// returned by 0x446b3f0. Sites 0x2c49d8e, 0x38b4796, 0x55af14e and
/// 0x55b4e4e pass the same store's word at +0x58 (`default_metadata`).
pub fn register_margin_table(
    store: &mut Store,
    raw: RawMarginTable,
    metadata: u64,
) -> Result<(), RegistrationError> {
    let table = validate_margin_table(raw, metadata)?;
    insert_custom_table(store, table)
}

/// Custom-table IDs start here; lower IDs name built-in rows. Every #115 user
/// of the custom-map search tests an ID only when it is at least this
/// (`cmp ..., 0x32` at 0x297c476, 0x2c44352, 0x55a61a2, 0x55a69e2, 0x28d3dcc,
/// 0x5392e92, 0x539dcb2 and 0x3c4226b), and the resolver serves lower IDs
/// from the built-ins (0x3c4315d).
pub const FIRST_CUSTOM_TABLE_ID: u32 = 50;

/// Result tag of a failed membership test (0x297c5c1, 0x3c42445, 0x2c44713,
/// 0x55a6563, 0x55a6da3, 0x28d58d7, 0x539496d, 0x539f78d). The payload dword
/// differs by site: the query 0x297c430 and asset-registration rule 5 in
/// 0x3c42130 report the tested ID (`check_table_id`); the pair checks and the
/// registration loops report a loop-carried value (`check_table_ids_in_order`).
pub const TABLE_ID_NOT_FOUND_TAG: u16 = 0x16a;

/// The guard each #115 user of the custom-map search runs on a margin-table
/// ID (evidence packet RE-007-node115-margin-search-users). An ID below 50
/// passes without a lookup, so 0 is accepted and resolves to the empty
/// built-in table. A larger ID must be a custom key; otherwise `Err(id)`.
/// `Err(id)` is the payload only at the per-ID sites, the query 0x297c430
/// (`ebp` at 0x297c5bd) and rule 5 (`r13d` at 0x3c4244b), where the stored
/// register is the one compared with 50. The batch sites report something
/// else; see `check_table_ids_in_order`.
pub fn check_table_id(store: &Store, id: u32) -> Result<(), u32> {
    if id < FIRST_CUSTOM_TABLE_ID {
        return Ok(());
    }
    let present = match &store.custom {
        CustomTables::Flat(rows) => lookup(rows, &id).is_ok(),
        CustomTables::Tree(tree) => tree.contains_key(&id),
    };
    if present {
        Ok(())
    } else {
        Err(id)
    }
}

/// The check the #115 pair checks (0x2c440c0, 0x55a5f10, 0x55a6750) and the
/// registration loops in 0x28cd7a0, 0x538cd30 and 0x5397b50 run over a batch,
/// in order: each ID passes `check_table_id`, and the first miss stops the
/// batch with tag `TABLE_ID_NOT_FOUND_TAG`. Its payload is not the missing ID.
/// The loop latch copies the ID of the pair just accepted (`mov r13d, r12d` at
/// 0x2c44195; `mov [rsp+0x200], r14d` at 0x28d3c8a) before the next ID is
/// loaded, and the miss stores that copy, so the result is
/// `Err(Some(previous accepted ID))`. A miss on the first pair stores a value
/// the function never set (the caller's `r13`, or the frame slot's earlier
/// contents): `Err(None)`. IDs below 50 are accepted unchecked and count as
/// accepted pairs.
pub fn check_table_ids_in_order<I>(store: &Store, ids: I) -> Result<(), Option<u32>>
where
    I: IntoIterator<Item = u32>,
{
    let mut previous = None;
    for id in ids {
        if check_table_id(store, id).is_err() {
            return Err(previous);
        }
        previous = Some(id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::margin_resolver::resolve;
    use crate::margin_tiers::TierTable;
    use RegistrationError::*;

    type Row = (u64, [u64; 2], u64, u8);

    fn lev(value: u8) -> NonZeroU8 {
        NonZeroU8::new(value).unwrap()
    }

    fn tier(lower_bound: u64, max: u8) -> RawMarginTier {
        RawMarginTier {
            lower_bound,
            max_leverage: lev(max),
        }
    }

    fn raw(tiers: &[RawMarginTier]) -> RawMarginTable {
        RawMarginTable {
            description: "t".into(),
            margin_tiers: tiers.to_vec(),
        }
    }

    /// `StoredTable` has no `Debug`; this wrapper lets `unwrap_err` name a table.
    struct Checked(StoredTable);

    impl fmt::Debug for Checked {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            let rows = rows(&self.0.tiers);
            write!(
                f,
                "StoredTable({:?}, {rows:?}, {})",
                self.0.name, self.0.metadata
            )
        }
    }

    impl std::ops::Deref for Checked {
        type Target = StoredTable;

        fn deref(&self) -> &StoredTable {
            &self.0
        }
    }

    fn validate(table: RawMarginTable) -> Result<Checked, RegistrationError> {
        validate_margin_table(table, 7).map(Checked)
    }

    fn check(tiers: &[RawMarginTier]) -> Result<Checked, RegistrationError> {
        validate(raw(tiers))
    }

    fn rows(tiers: &TierStorage) -> Vec<Row> {
        let TierStorage::Flat(rows) = tiers else {
            panic!("expected flat tier storage");
        };
        rows.iter()
            .map(|(key, row)| (*key, row.prefix, row.deduction, row.leverage.get()))
            .collect()
    }

    fn store() -> Store {
        Store {
            prefix: [0; 6],
            custom: seed_custom_tables(17),
            unknown: 0,
            default_metadata: 17,
        }
    }

    fn ids(store: &Store) -> Vec<u32> {
        match &store.custom {
            CustomTables::Flat(rows) => rows.iter().map(|(id, _)| *id).collect(),
            CustomTables::Tree(tree) => tree.keys().copied().collect(),
        }
    }

    fn is_tree(store: &Store) -> bool {
        matches!(store.custom, CustomTables::Tree(_))
    }

    fn table(id: u32) -> StoredTable {
        check(&[tier(0, (id % 50 + 1) as u8)]).unwrap().0
    }

    #[test]
    fn wire_tier_layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<RawMarginTier>(), 16);
        assert_eq!(offset_of!(RawMarginTier, lower_bound), 0);
        assert_eq!(offset_of!(RawMarginTier, max_leverage), 8);
    }

    #[test]
    fn nonzero_wire_decoder() {
        assert_eq!(decode_max_leverage(0), None);
        assert_eq!(decode_max_leverage(256), None);
        assert_eq!(decode_max_leverage(u64::MAX), None);
        for value in [-1, 0, 256, i64::MIN, i64::MAX] {
            assert_eq!(decode_max_leverage_signed(value), None);
        }
        for value in 1..=255u8 {
            assert_eq!(decode_max_leverage(value.into()), Some(lev(value)));
            assert_eq!(decode_max_leverage_signed(value.into()), Some(lev(value)));
        }
    }

    #[test]
    fn description_and_count_limits() {
        let long = RawMarginTable {
            description: "x".repeat(251),
            margin_tiers: vec![tier(1, 51); 4],
        };
        assert_eq!(validate(long).unwrap_err(), DescriptionTooLong(251));
        let bytes = RawMarginTable {
            description: "\u{e9}".repeat(126),
            margin_tiers: vec![tier(0, 1)],
        };
        assert_eq!(validate(bytes).unwrap_err(), DescriptionTooLong(252));
        let limit = RawMarginTable {
            description: "x".repeat(250),
            margin_tiers: vec![tier(0, 1)],
        };
        assert_eq!(validate(limit).unwrap().name.len(), 250);
        let four = [tier(1, 51), tier(1, 51), tier(1, 51), tier(1, 51)];
        assert_eq!(check(&four).unwrap_err(), InvalidInputLength(4));
        assert_eq!(check(&[]).unwrap_err(), InvalidNewMarginTable(EMPTY_TIERS));
    }

    #[test]
    fn first_tier_rules() {
        let limit = NTL_INPUT_LIMIT;
        assert_eq!(
            check(&[tier(limit, 51)]).unwrap_err(),
            InvalidInputNumber(limit)
        );
        assert_eq!(
            check(&[tier(u64::MAX, 1)]).unwrap_err(),
            InvalidInputNumber(u64::MAX)
        );
        let start = InvalidNewMarginTable(FIRST_BOUND_NOT_ZERO);
        assert_eq!(check(&[tier(limit - 1, 51)]).unwrap_err(), start);
        assert_eq!(check(&[tier(1, 51)]).unwrap_err(), start);
        assert_eq!(check(&[tier(0, 51)]).unwrap_err(), MaxLeverageTooBig(51));
        assert_eq!(check(&[tier(0, 255)]).unwrap_err(), MaxLeverageTooBig(255));
        for max in 1..=MAX_TIER_LEVERAGE {
            let table = check(&[tier(0, max)]).unwrap();
            assert_eq!(rows(&table.tiers), vec![(0, [0, 0], 0, max)]);
            assert_eq!((table.name.as_str(), table.metadata), ("t", 7));
        }
    }

    #[test]
    fn later_bound_rules() {
        assert!(check(&[tier(0, 50), tier(MAX_LOWER_BOUND, 1)]).is_ok());
        let large = InvalidNewMarginTable(NTL_BOUND_TOO_LARGE);
        assert_eq!(
            check(&[tier(0, 50), tier(MAX_LOWER_BOUND + 1, 1)]).unwrap_err(),
            large
        );
        assert_eq!(
            check(&[tier(0, 50), tier(NTL_INPUT_LIMIT, 1)]).unwrap_err(),
            InvalidInputNumber(NTL_INPUT_LIMIT)
        );
        // The second bound is checked before the second tier's leverage,
        // but after every first-tier check.
        assert_eq!(
            check(&[tier(0, 50), tier(MAX_LOWER_BOUND + 1, 60)]).unwrap_err(),
            large
        );
        assert_eq!(
            check(&[tier(0, 51), tier(MAX_LOWER_BOUND + 1, 1)]).unwrap_err(),
            MaxLeverageTooBig(51)
        );
    }

    #[test]
    fn check_order_inside_the_loop() {
        let decrease = InvalidNewMarginTable(MAX_NOT_DECREASING);
        let increase = InvalidNewMarginTable(BOUND_NOT_INCREASING);
        let large = InvalidNewMarginTable(NTL_BOUND_TOO_LARGE);
        assert_eq!(check(&[tier(0, 50), tier(10, 50)]).unwrap_err(), decrease);
        assert_eq!(check(&[tier(0, 40), tier(10, 50)]).unwrap_err(), decrease);
        assert_eq!(check(&[tier(0, 50), tier(0, 40)]).unwrap_err(), increase);
        assert_eq!(
            check(&[tier(0, 50), tier(0, 51)]).unwrap_err(),
            MaxLeverageTooBig(51)
        );
        assert_eq!(check(&[tier(0, 50), tier(0, 50)]).unwrap_err(), decrease);
        // The next tier's bound precedes the current bound-order check...
        assert_eq!(
            check(&[tier(0, 50), tier(0, 40), tier(MAX_LOWER_BOUND + 1, 30)]).unwrap_err(),
            large
        );
        assert_eq!(
            check(&[tier(0, 50), tier(0, 40), tier(NTL_INPUT_LIMIT, 60)]).unwrap_err(),
            InvalidInputNumber(NTL_INPUT_LIMIT)
        );
        // ...and follows the current leverage checks.
        assert_eq!(
            check(&[tier(0, 50), tier(5, 50), tier(MAX_LOWER_BOUND + 1, 30)]).unwrap_err(),
            decrease
        );
        assert_eq!(
            check(&[tier(0, 50), tier(5, 40), tier(5, 30)]).unwrap_err(),
            increase
        );
        assert_eq!(
            check(&[tier(0, 50), tier(5, 40), tier(6, 40)]).unwrap_err(),
            decrease
        );
        assert_eq!(
            check(&[tier(0, 50), tier(5, 40), tier(6, 51)]).unwrap_err(),
            MaxLeverageTooBig(51)
        );
    }

    #[test]
    fn deductions_and_upper_bounds() {
        let two = check(&[tier(0, 50), tier(100_000_000, 25)]).unwrap();
        assert_eq!(
            rows(&two.tiers),
            vec![
                (0, [1, 100_000_000], 0, 50),
                (100_000_000, [0, 0], 1_000_000, 25)
            ]
        );
        let three = check(&[tier(0, 50), tier(100_000_000, 25), tier(500_000_000, 10)]).unwrap();
        assert_eq!(
            rows(&three.tiers),
            vec![
                (0, [1, 100_000_000], 0, 50),
                (100_000_000, [1, 500_000_000], 1_000_000, 25),
                (500_000_000, [0, 0], 16_000_000, 10),
            ]
        );
        // Each quotient is floored separately: 7/4 - 7/6 = 0, then 0 + 11/2 - 11/4 = 3.
        let floors = check(&[tier(0, 3), tier(7, 2), tier(11, 1)]).unwrap();
        assert_eq!(
            rows(&floors.tiers),
            vec![(0, [1, 7], 0, 3), (7, [1, 11], 0, 2), (11, [0, 0], 3, 1)]
        );
        let widest = check(&[tier(0, 50), tier(MAX_LOWER_BOUND, 1)]).unwrap();
        assert_eq!(
            rows(&widest.tiers)[1],
            (MAX_LOWER_BOUND, [0, 0], 490_000_000_000_000, 1)
        );
    }

    #[test]
    fn deduction_saturates_like_the_carry_and_borrow_branches() {
        assert_eq!(next_deduction(u64::MAX, 100, lev(1), lev(2)), u64::MAX - 25);
        assert_eq!(next_deduction(0, 100, lev(2), lev(1)), 0);
        assert_eq!(next_deduction(5, 100, lev(2), lev(1)), 0);
    }

    /// Every list of one to three tiers over boundary bounds and leverages is
    /// accepted exactly when it meets the documented rules. Each accepted
    /// table has key 0 first and satisfies the first-tier premise.
    #[test]
    fn exhaustive_boundary_domain() {
        let bounds = [
            0,
            1,
            2,
            MAX_LOWER_BOUND,
            MAX_LOWER_BOUND + 1,
            NTL_INPUT_LIMIT,
            u64::MAX,
        ];
        let leverages = [1, 2, 25, 49, 50, 51, 255];
        let singles: Vec<RawMarginTier> = bounds
            .iter()
            .flat_map(|&b| leverages.iter().map(move |&m| tier(b, m)))
            .collect();
        let mut lists: Vec<Vec<RawMarginTier>> = Vec::new();
        let mut frontier: Vec<Vec<RawMarginTier>> = vec![Vec::new()];
        for _ in 0..MAX_TIERS {
            frontier = frontier
                .iter()
                .flat_map(|list| {
                    singles
                        .iter()
                        .map(move |t| [list.as_slice(), &[*t]].concat())
                })
                .collect();
            lists.extend(frontier.iter().cloned());
        }
        let (mut accepted, mut rejected) = (0, 0);
        for tiers in &lists {
            let valid = tiers[0].lower_bound == 0
                && tiers
                    .iter()
                    .all(|t| t.max_leverage.get() <= MAX_TIER_LEVERAGE)
                && tiers[1..].iter().all(|t| t.lower_bound <= MAX_LOWER_BOUND)
                && tiers
                    .windows(2)
                    .all(|w| w[0].lower_bound < w[1].lower_bound)
                && tiers
                    .windows(2)
                    .all(|w| w[0].max_leverage > w[1].max_leverage);
            match check(tiers) {
                Ok(table) => {
                    assert!(valid, "{tiers:?}");
                    accepted += 1;
                    let got = rows(&table.tiers);
                    let mut deduction = 0;
                    for (i, t) in tiers.iter().enumerate() {
                        if i > 0 {
                            let p = tiers[i - 1].max_leverage;
                            deduction = next_deduction(deduction, t.lower_bound, t.max_leverage, p);
                        }
                        let upper = tiers.get(i + 1).map_or([0, 0], |n| [1, n.lower_bound]);
                        assert_eq!(
                            got[i],
                            (t.lower_bound, upper, deduction, t.max_leverage.get())
                        );
                    }
                    assert_eq!(got.len(), tiers.len());
                    assert_eq!(got[0].0, 0);
                    let first = TierTable {
                        prefix: [0; 2],
                        tiers: &table.tiers,
                    }
                    .first_tier();
                    assert!((1..=MAX_TIER_LEVERAGE).contains(&first.leverage.get()));
                }
                Err(_) => {
                    assert!(!valid, "{tiers:?}");
                    rejected += 1;
                }
            }
        }
        assert_eq!(accepted + rejected, 49 + 49 * 49 + 49 * 49 * 49);
        // Rules count: 5 leverages alone, 3 later bounds x C(5, 2) leverage pairs,
        // and C(3, 2) bound pairs x C(5, 3) leverage triples.
        assert_eq!(accepted, 5 + 3 * 10 + 3 * 10);
    }

    #[test]
    fn ids_cap_and_representation() {
        let mut s = store();
        assert_eq!(ids(&s), vec![SEED_TABLE_ID]);
        for id in 51..150u32 {
            register_margin_table(&mut s, raw(&[tier(0, 10)]), 0).unwrap();
            assert_eq!(*ids(&s).last().unwrap(), id);
            // 64 flat entries (IDs 50..=113) become a tree when ID 114 arrives.
            assert_eq!(is_tree(&s), id >= 114, "after {id}");
        }
        assert_eq!(ids(&s), (50..150).collect::<Vec<_>>());
        assert_eq!(
            register_margin_table(&mut s, raw(&[tier(0, 10)]), 0).unwrap_err(),
            TooManyMarginTables
        );
        // The validator runs first at every site, so its errors win on a full store.
        assert_eq!(
            register_margin_table(&mut s, raw(&[tier(1, 10)]), 0).unwrap_err(),
            InvalidNewMarginTable(FIRST_BOUND_NOT_ZERO)
        );
    }

    #[test]
    fn short_trees_are_flattened_before_insert() {
        let mut s = store();
        s.custom = CustomTables::Tree((50..81).map(|id| (id, table(id))).collect());
        insert_custom_table(&mut s, table(81)).unwrap();
        assert!(!is_tree(&s));
        assert_eq!(ids(&s), (50..=81).collect::<Vec<_>>());
        s.custom = CustomTables::Tree((50..82).map(|id| (id, table(id))).collect());
        insert_custom_table(&mut s, table(82)).unwrap();
        assert!(is_tree(&s));
        assert_eq!(ids(&s), (50..=82).collect::<Vec<_>>());
    }

    #[test]
    fn invalid_ids() {
        let mut s = store();
        s.custom = CustomTables::Flat(VecDeque::new());
        assert_eq!(
            insert_custom_table(&mut s, table(0)).unwrap_err(),
            InvalidMarginTableId
        );
        s.custom = CustomTables::Tree(BTreeMap::new());
        assert_eq!(
            insert_custom_table(&mut s, table(0)).unwrap_err(),
            InvalidMarginTableId
        );
        for (last, accepted) in [(49, false), (50, true), (u32::MAX, false)] {
            s.custom = CustomTables::Flat(VecDeque::from([(last, table(last))]));
            let result = insert_custom_table(&mut s, table(last));
            assert_eq!(result.is_ok(), accepted, "last {last}");
            if !accepted {
                assert_eq!(result.unwrap_err(), InvalidMarginTableId);
            }
        }
    }

    #[test]
    fn resolver_reads_the_registered_tiers() {
        let mut s = store();
        let tiers = [tier(0, 50), tier(100_000_000, 25)];
        let metadata = s.default_metadata;
        register_margin_table(&mut s, raw(&tiers), metadata).unwrap();
        let view = resolve(&s, 51);
        assert_eq!((view.name, view.metadata), ("t", 17));
        assert_eq!(rows(view.tiers), rows(&check(&tiers).unwrap().tiers));
        let first = TierTable {
            prefix: [0; 2],
            tiers: view.tiers,
        }
        .first_tier();
        assert_eq!((first.leverage.get(), first.deduction), (50, 0));
        let seed = resolve(&s, SEED_TABLE_ID);
        assert_eq!((seed.name, seed.metadata), ("", 17));
        assert_eq!(rows(seed.tiers), vec![(0, [0, 0], 0, 50)]);
    }

    #[test]
    fn tags_and_display() {
        let cases = [
            (MaxLeverageTooBig(51), 0x42, "Max leverage too big."),
            (InvalidInputNumber(1), 0x154, "Invalid input number"),
            (InvalidInputLength(4), 0x158, "Invalid input length"),
            (
                InvalidNewMarginTable(EMPTY_TIERS),
                0x16b,
                "Invalid new margin table: empty tiers",
            ),
            (
                DescriptionTooLong(251),
                0x16c,
                "Margin table description too long",
            ),
            (InvalidMarginTableId, 0x16d, "Invalid margin table id"),
            (
                TooManyMarginTables,
                0x17b,
                "Exceeded max number of margin tables.",
            ),
        ];
        for (error, tag, text) in cases {
            assert_eq!((error.tag(), error.to_string()), (tag, text.to_string()));
        }
    }
}
