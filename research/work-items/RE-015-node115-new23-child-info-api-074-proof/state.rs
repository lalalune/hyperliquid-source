// SPDX-License-Identifier: MIT
// Layout model of the node 115 margin-table query 0x297c430 (DEX lookup, check_table_id, resolve, view).
// Types are stand-ins with the observed layout; see README.
use std::collections::{BTreeMap, VecDeque};
#[repr(C)]
pub struct State {
    prefix: [u8; 0x1330],
    dexes: Vec<Dex>,
    rest: [u8; 0x100],
}
#[repr(C)]
pub struct Dex {
    prefix: [u64; 6],
    custom: CustomTables,
    unknown: u64,
    default_metadata: u64,
}
pub struct StoredTable {
    name: String,
    tiers: [u64; 4],
    metadata: u64,
}
pub enum CustomTables {
    Flat(VecDeque<(u32, StoredTable)>),
    Tree(BTreeMap<u32, StoredTable>),
}
pub use err::{Error, Sub};
use info_margin_table::mtinfo::MarginTableInfo as View;
use projection::Resolved;
extern "Rust" {
    fn lookup<'a>(dexes: &'a Vec<Dex>, name: &str) -> Result<&'a Dex, Error>;
    fn resolve(d: &Dex, id: u32) -> Resolved<'_>;
}
#[inline(never)]
fn search(rows: &VecDeque<(u32, StoredTable)>, id: &u32) -> Result<usize, usize> {
    rows.binary_search_by(|(key, _)| key.cmp(id))
}
fn check_table_id(d: &Dex, id: u32) -> Result<(), u32> {
    if id < 50 {
        return Ok(());
    }
    let present = match &d.custom {
        CustomTables::Flat(rows) => search(rows, &id).is_ok(),
        CustomTables::Tree(tree) => tree.contains_key(&id),
    };
    if present {
        Ok(())
    } else {
        Err(id)
    }
}
pub struct Query {
    name: String,
    id: u32,
}
fn table_view(d: &Dex, id: u32) -> Result<View, Error> {
    let r;
    check_table_id(d, id).map_err(Sub::NotFound)?;
    r = unsafe { resolve(d, id) };
    #[cfg(prefix_only)]
    return Ok(View::from(r.input));
    #[cfg(not(prefix_only))]
    Ok(View::from(r))
}
#[inline(never)]
fn margin_table(q: Query, s: &State) -> Result<Result<View, Error>, Error> {
    let Query { name, id } = q;
    unsafe { lookup(&s.dexes, &name) }.map(|d| table_view(d, id))
}
#[no_mangle]
pub fn call(q: Query, s: &State) -> Result<Result<View, Error>, Error> {
    margin_table(q, s)
}
#[no_mangle]
pub fn call2(d: &Dex, id: &u32) -> Result<usize, usize> {
    match &d.custom {
        CustomTables::Flat(r) => search(r, id),
        _ => Ok(0),
    }
}
const _: () = assert!(size_of::<Result<Result<View, Error>, Error>>() == 0x80);
