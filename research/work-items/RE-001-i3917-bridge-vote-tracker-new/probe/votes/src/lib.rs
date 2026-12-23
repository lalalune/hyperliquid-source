pub mod l1_map;
use l1_map::L1Map;

pub struct Tracker {
    pub name: String,
    pub a: f64,
    pub b: f64,
    pub votes: L1Map<u64, Vec<String>>,
}

impl Tracker {
    #[inline(never)]
    pub fn new(name: &str, a: f64, b: f64) -> Self {
        Self { votes: L1Map::default(), name: name.to_string(), a, b }
    }
}
