//! Layout witnesses only. No assumptions about inactive event fields.
#![forbid(unsafe_code)]

pub fn perpetual(rows: &mut Vec<[u64; 87]>, row: [u64; 87]) {
    rows.push(row);
}

pub fn spot(rows: &mut Vec<[u64; 89]>, row: [u64; 89]) {
    rows.push(row);
}

// Keep alignment variable in the shared growth routine.
pub fn address(rows: &mut Vec<[u8; 20]>, row: [u8; 20]) {
    rows.push(row);
}
