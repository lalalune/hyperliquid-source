//! Standalone std build for the asset reader. Give the resolver's six
//! previously opaque prefix words a typed universe, without aliasing a Store.
#![forbid(unsafe_code)]
#[path = "../clearinghouse/src/margin_resolver.rs"]
pub mod margin_resolver;
#[path = "../clearinghouse/src/margin_tiers.rs"]
pub mod margin_tiers;

use margin_resolver::{lookup, CustomTables, Resolved, BUILTINS};

#[repr(C)]
pub struct Asset {
    pub prefix: [u64; 3],
    pub table_id: u32,
}

#[repr(C)]
pub struct Meta {
    pub assets: Vec<Asset>,
    pub opaque: [u64; 3],
    pub custom: CustomTables,
    pub unknown: u64,
    pub default_metadata: u64,
}

/// Same two storage cases as margin_resolver::resolve with the typed prefix.
#[inline(never)]
pub fn resolve_asset_table(meta: &Meta, id: u32) -> Resolved<'_> {
    if id < 50 {
        return Resolved {
            name: "",
            tiers: &BUILTINS[id as usize],
            metadata: meta.default_metadata,
        };
    }
    let table = match &meta.custom {
        CustomTables::Tree(tree) => tree.get(&id),
        CustomTables::Flat(rows) => lookup(rows, &id)
            .ok()
            .and_then(|index| rows.get(index))
            .map(|pair| &pair.1),
    }
    .unwrap();
    Resolved {
        name: &table.name,
        tiers: &table.tiers,
        metadata: table.metadata,
    }
}
