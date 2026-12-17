#[no_mangle]
pub fn append(rows: &mut Vec<[u64; 9]>, row: [u64; 9]) {
    rows.push(row)
}
