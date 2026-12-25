#[unsafe(no_mangle)]
pub fn keys(rows: std::collections::BTreeMap<Key, Value>) -> Vec<Key> {
    rows.into_keys().collect()
}
