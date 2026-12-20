// Separate uses of the same buffer in the type-defining crate.
#[inline(never)]
pub fn append(rows: &mut Vec<Loaded>, value: Loaded) {
    rows.push(value);
}

#[inline(never)]
pub fn resize_rows(rows: &mut Vec<Loaded>, additional: usize) {
    rows.reserve(additional);
}
