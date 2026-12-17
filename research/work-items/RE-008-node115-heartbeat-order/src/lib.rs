pub type Key = [u8; 20];
pub enum Class {
    Missing,
    Age(f64),
    Ratio(f64),
}
pub type Row = (Key, Class);

#[inline]
pub fn order_by_key(rows: &mut [Row]) {
    rows.sort_by(|a, b| a.0.cmp(&b.0));
}

#[inline(never)]
pub fn ordered_tree(mut rows: Vec<Row>) -> std::collections::BTreeMap<Key, Class> {
    order_by_key(&mut rows);
    rows.into_iter().collect()
}
