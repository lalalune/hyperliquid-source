
use crate::outcome::{UnvalidatedKeyword, HintKind};
macro_rules! pair_use {
    ($append:ident, $collect:ident, $key:ty, $value:ty) => {
        #[inline(never)]
        pub fn $append(v: &mut Vec<($key, $value)>, row: ($key, $value)) { v.push(row); }
        #[inline(never)]
        pub fn $collect(v: Vec<($key, $value)>) -> Option<L1Map<$key, $value>> {
            L1Map::from_unique_rows(v)
        }
    }
}
pair_use!(append_hint, collect_hint, UnvalidatedKeyword, HintKind);
pair_use!(append_value, collect_value, UnvalidatedKeyword, UnvalidatedString);
pair_use!(append_hash, collect_hash, Hash, bool);
pair_use!(append_addr, collect_addr, Address, bool);
