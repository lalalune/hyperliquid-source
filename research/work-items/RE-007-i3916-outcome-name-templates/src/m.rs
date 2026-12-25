use std::collections::BTreeMap;
pub struct Map(pub BTreeMap<String, String>);
impl Map {
    #[inline(never)]
    pub fn get(&self, k: &str) -> Option<&String> {
        std::hint::black_box(self).0.get(k)
    }
}

#[inline(never)]
pub fn mk(n: usize) -> String { String::with_capacity(n) }

