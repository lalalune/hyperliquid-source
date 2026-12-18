
#[inline(never)]
pub fn push(rows: &mut Vec<Row96>, row: Row96) {
    rows.push(row)
}

#[inline(never)]
pub fn tree(rows: Vec<Row96>) -> std::collections::BTreeMap<[u8; 20], Value> {
    rows.into_iter().collect()
}
