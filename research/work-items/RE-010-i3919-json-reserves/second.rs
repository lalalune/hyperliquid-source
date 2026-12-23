
// Second reader area. The map's reader is 0x3c75e50. Its pairs take 184 bytes and own nothing.
pub mod at_40fc190 {
    use super::*;
    #[derive(Deserialize)]
    pub struct Reserves {
        #[serde(default)] pub u: bool,
        #[serde(alias = "pif")] pub p: u64,
        #[serde(alias = "ttr")] pub t: small_map::SmallMap<u64, [u64; 22]>,
    }
}
/// A second consumer. It keeps the tree iterator out of line, so that the tree drop is inlined.
#[no_mangle]
#[inline(never)]
pub fn keep_iterator(m: std::collections::BTreeMap<u64, [u64; 22]>) -> Vec<(u64, [u64; 22])> { m.into_iter().collect() }

/// The numeric field before the flag: both are read by the same functions.
pub mod other_order {
    use super::*;
    #[derive(Deserialize)]
    pub struct Reserves {
        #[serde(alias = "pif")] pub p: u64,
        #[serde(default)] pub u: bool,
        #[serde(alias = "ttr")] pub t: small_map::SmallMap<u64, [u64; 22]>,
    }
}
