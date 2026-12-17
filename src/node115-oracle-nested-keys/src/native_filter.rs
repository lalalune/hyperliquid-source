//! Single-phase filtered cursor for #115 at 0x5acec10 and 0x5acf070.
//! Layout checks describe this compiler build. No foreign pointers are imported.
use super::{Address, Entries, Map, Outer};

/// Only the word at byte 16 has an established interpretation here.
#[repr(C)]
pub struct Value {
    pub prefix: [u64; 2],
    pub selection: u64,
    pub suffix: [u64; 8],
}

#[repr(C)]
#[derive(Debug, PartialEq, Eq)]
pub struct Row {
    pub address: Address,
    pub key: u64,
}

#[repr(C)]
pub struct Child<'a> {
    rows: Entries<'a, u64, Value>,
    wanted: &'a u64,
    address: Address,
}

impl<'a> Child<'a> {
    pub fn new(address: Address, rows: &'a Map<u64, Value>, wanted: &'a u64) -> Self {
        Self {
            rows: rows.entries(),
            wanted,
            address,
        }
    }

    fn next_match(&mut self) -> Option<Row> {
        let (&key, _) = self
            .rows
            .find(|(_, value)| value.selection == *self.wanted)?;
        Some(Row {
            address: self.address,
            key,
        })
    }
}

#[repr(C)]
pub struct Walk<'a> {
    outer: Option<Entries<'a, Address, Map<u64, Value>>>,
    wanted: &'a u64,
    active: Option<Child<'a>>,
    supplement: Option<Child<'a>>,
}

impl<'a> Walk<'a> {
    /// Each supplied map starts at its first remaining entry.
    pub fn new(
        outer: Option<&'a Outer<Value>>,
        wanted: &'a u64,
        active: Option<Child<'a>>,
        supplement: Option<Child<'a>>,
    ) -> Self {
        Self {
            outer: outer.map(Map::entries),
            wanted,
            active,
            supplement,
        }
    }
}

impl Iterator for Walk<'_> {
    type Item = Row;

    fn next(&mut self) -> Option<Row> {
        loop {
            if let Some(child) = &mut self.active {
                if let Some(row) = child.next_match() {
                    return Some(row);
                }
                self.active = None;
            }
            let Some((&address, rows)) = self.outer.as_mut().and_then(Iterator::next) else {
                break;
            };
            self.active = Some(Child::new(address, rows, self.wanted));
        }
        let row = self.supplement.as_mut()?.next_match();
        if row.is_none() {
            self.supplement = None;
        }
        row
    }
}

#[cfg(target_arch = "x86_64")]
const _: () = {
    use std::mem::offset_of;
    assert!(size_of::<Value>() == 88 && offset_of!(Value, selection) == 16);
    assert!(size_of::<(u64, Value)>() == 96 && offset_of!((u64, Value), 1) == 8);
    assert!(size_of::<(Address, Map<u64, Value>)>() == 56);
    assert!(offset_of!((Address, Map<u64, Value>), 1) == 24);
    assert!(size_of::<Row>() == 32 && offset_of!(Row, key) == 24);
    assert!(size_of::<Option<Row>>() == 40);
    assert!(offset_of!(Child, wanted) == 72 && offset_of!(Child, address) == 80);
    assert!(offset_of!(Walk, wanted) == 72 && offset_of!(Walk, active) == 80);
    assert!(offset_of!(Walk, supplement) == 184 && size_of::<Walk>() == 288);
};
