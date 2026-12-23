// MIT. Node #115 layout projection for the two DEX-name admission selectors.
// Only read the fields used by the selectors and by 0x446af70.
#![forbid(unsafe_code)]

#[repr(u16)]
#[derive(Debug)]
pub enum DispatchError<'a> {
    First = 0,
    UnknownPdi = 0x156,
    NameTooLong(&'a String) = 0x158,
    Other([u128; 6]) = 417,
}

#[repr(C)]
pub struct DexRegistryCtx<const OFF: usize> {
    pub prefix: [u8; OFF],
    pub dex_table: Vec<DexEntry>,
}

#[repr(C)]
pub struct DexEntry {
    prefix: [u8; 0x50],
    pub dex_id: usize,
    before_kind: [u8; 0x378 - 0x58],
    kind: i64,
    before_schema: [u8; 0x4a0 - 0x380],
    schema: Box<String>,
    tail: [u8; 0x510 - 0x4a8],
}

const _: () = {
    use std::mem::{offset_of, size_of};
    assert!(size_of::<DexEntry>() == 0x510);
    assert!(offset_of!(DexEntry, dex_id) == 0x50);
    assert!(offset_of!(DexEntry, kind) == 0x378);
    assert!(offset_of!(DexEntry, schema) == 0x4a0);
    assert!(size_of::<DispatchError>() == 0x70);
};

#[inline(never)]
pub fn lookup_dex_entry<'a>(
    table: &'a Vec<DexEntry>,
    name: &str,
) -> Result<&'a DexEntry, DispatchError<'a>> {
    if name.is_empty() {
        return Ok(&table[0]);
    }
    table
        .iter()
        .find(|entry| entry.kind != i64::MIN && entry.schema.as_str() == name)
        .ok_or(DispatchError::UnknownPdi)
}

#[cfg(test)]
pub fn entry(dex_id: usize, kind: i64, name: &str) -> DexEntry {
    DexEntry {
        prefix: [0; 0x50],
        dex_id,
        before_kind: [0; 0x378 - 0x58],
        kind,
        before_schema: [0; 0x4a0 - 0x380],
        schema: Box::new(name.to_string()),
        tail: [0; 0x510 - 0x4a8],
    }
}
