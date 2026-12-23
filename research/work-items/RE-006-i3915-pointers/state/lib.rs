#![forbid(unsafe_code)]
#[path = "../common.rs"]
mod query;
use fam_a_decode::{book::*, oracle_hip3::ReferenceOracleKey};
use serde::de::value::Error;

pub fn description() -> &'static [&'static str] {
    query::schema::<OrderDescription>()
}
pub fn oracle_key() -> &'static [&'static str] {
    query::schema::<ReferenceOracleKey>()
}
pub fn slab() -> Error {
    query::empty_sequence::<Slab<BookOrder<PerpMarket>>>()
}
pub fn book() -> Error {
    query::empty_sequence::<Book<PerpMarket>>()
}
pub fn twap() -> Error {
    query::empty_sequence::<TwapState<PerpMarket>>()
}
pub fn perp() -> Error {
    query::empty_sequence::<PerpData>()
}

pub fn level() -> Error {
    query::empty_sequence::<Level<PerpMarket>>()
}
pub fn order_core() -> Error {
    query::empty_sequence::<OrderCore<PerpMarket>>()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_boundaries() {
        for (name, size, missing, err) in [
            ("Slab", 3, 0, slab()),
            ("Book", 8, 0, book()),
            ("Level", 6, 5, level()),
            ("OrderCore", 9, 7, order_core()),
            ("TwapState", 7, 0, twap()),
            ("PerpData", 5, 3, perp()),
        ] {
            let empty = err.to_string();
            println!("{name} empty sequence -> {empty}");
            assert_eq!(
                empty,
                format!("invalid length {missing}, expected struct {name} with {size} elements")
            );
        }
    }
    #[test]
    fn variants() {
        println!("{:?} {:?}", description(), oracle_key());
        assert_eq!(description().len(), 22);
        assert_eq!(oracle_key(), ["s", "p"]);
    }
}
