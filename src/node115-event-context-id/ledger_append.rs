//! Append arm of node #115 0x51ca4e0 for a valid, owned vector.
//! Only the storage layout is known. Callers initialize all record bytes.
#[repr(C, align(8))]
pub struct Entry(pub [u8; 248]);

pub fn append(items: &mut Vec<Entry>, record: Entry) {
    items.push(record);
}
