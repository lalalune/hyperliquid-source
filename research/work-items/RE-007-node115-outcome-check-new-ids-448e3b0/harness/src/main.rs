#![forbid(unsafe_code)]
//! Clean-room reconstruction of node #115 outcome template ID registration guard
//! at FDE `0x448e3b0..0x448e648` (664 B, component `exchange`, MIT).

use node115_base::l1_map::L1Map;
use std::hint::black_box;

#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// u16-tagged 0x70-byte error, align 16 (`Ok(()) = 0x1a2`, `Msg(&'static str) = 0x191`),
/// matching sibling `RE-007-node115-outcome-named-template` (`0x448e650`).
#[allow(dead_code)]
#[repr(u16)]
#[derive(Debug, PartialEq, Eq)]
pub enum DexError {
    Message(String) = 0,
    Pair(String, String) = 2,
    Detailed(String, Vec<u64>, String) = 16,
    Boxed(Box<DexError>) = 0x100,
    Wide(String, String, String, String) = 0x101,
    Wide128(u128) = 0x102,
    Msg(&'static str) = 0x191,
    NoEntry = 0x19d,
    NoTable = 0x19e,
    Last = 0x1a1,
}

mod tpl;

fn main() {
    black_box(
        tpl::named
            as fn(&L1Map<String, tpl::Template>, &tpl::Args, &String, &u64) -> Result<tpl::Built, DexError>,
    );
    black_box(
        tpl::call_checks
            as fn(&L1Map<String, tpl::Template>, &[&String], &String) -> Result<(), DexError>,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_template(name: &str) -> tpl::Template {
        tpl::Template {
            name: name.to_string(),
            pad: [0; 7],
            parent: tpl::Parent::None,
            tail: [0; 2],
        }
    }

    #[test]
    fn check_new_ids_validates_duplicates_existing_and_limit() {
        let mut map: L1Map<String, tpl::Template> = L1Map::new();
        map.insert("existing".to_string(), dummy_template("existing"));

        let a = "alpha".to_string();
        let b = "beta".to_string();
        let ex = "existing".to_string();

        assert_eq!(tpl::check_new_ids(&map, &[]), Ok(()));
        assert_eq!(tpl::check_new_ids(&map, &[&a, &b]), Ok(()));
        assert_eq!(
            tpl::check_new_ids(&map, &[&a, &a]),
            Err(DexError::Msg("template already registered"))
        );
        assert_eq!(
            tpl::check_new_ids(&map, &[&ex]),
            Err(DexError::Msg("template already registered"))
        );

        // Promote to Large (BTreeMap) and verify both existing-key rejection and 10_000 cap.
        for i in 0..10_000usize {
            map.insert(format!("k{i:05}"), dummy_template("t"));
        }
        assert!(map.is_large());
        let k0 = "k00000".to_string();
        assert_eq!(
            tpl::check_new_ids(&map, &[&k0]),
            Err(DexError::Msg("template already registered"))
        );
        assert_eq!(
            tpl::check_new_ids(&map, &[&a]),
            Err(DexError::Msg("limit exceeded"))
        );
    }
}
