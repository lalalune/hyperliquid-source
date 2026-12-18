#[inline(always)]
pub fn order(rows: &mut [(String, u64)]) {
    rows.sort_by_key(|x| std::cmp::Reverse(x.1));
}
pub fn sort(rows: &mut [(String, u64)]) {
    order(rows)
}
