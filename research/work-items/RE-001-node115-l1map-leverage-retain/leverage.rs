// MIT. RE-001 #3906. Layout from RE-001-leverage-prune-38789d0.
#![allow(dead_code)]
#[cfg(not(test))]
mod jem;
mod l1_map;
mod meta;
use l1_map::L1Map;
use meta::{Leverage, PerpMeta, perp_default_leverage_420adb0 as default_leverage};

pub struct AssetEntry {
    pub leverage: Leverage,
    pub a: u64,
    pub middle: [u64; 3],
    pub b: u64,
    pub tail: u64,
}

const _: () = {
    assert!(size_of::<AssetEntry>() == 64);
    assert!(std::mem::offset_of!(AssetEntry, a) == 16);
    assert!(std::mem::offset_of!(AssetEntry, b) == 48);
};

type Key = u64;

// The checker inserts the same generic retain and shrink methods as the spot case.
// MAP_METHODS

#[cfg_attr(outlined, inline(never))]
pub fn is_default(v: &AssetEntry, user: [u8; 20], k: u64, meta: &PerpMeta) -> bool {
    let _user = user;
    let current = v.leverage;
    if (v.a | if cfg!(tail) { v.tail } else { v.b }) != 0 {
        return false;
    }
    let same = |d: &Leverage| current == *d;
    same(&default_leverage(k as usize, meta))
}

#[unsafe(no_mangle)]
pub fn prune(m: &mut L1Map<Key, AssetEntry>, user: &[u8; 20], meta: &PerpMeta) {
    m.retain(move |k, v| !is_default(v, *user, *k, meta))
}

#[cfg(test)]
mod tests {
    use super::*;
    use meta::{Map, MarginMode, PerpAssetInfo};

    fn row(leverage: Leverage) -> AssetEntry {
        AssetEntry { leverage, a: 0, middle: [1; 3], b: 0, tail: 1 }
    }

    #[test]
    fn observed_offsets_short_circuit_the_lookup() {
        let empty = PerpMeta {
            universe: vec![], pad18: [0; 3], margin_tables: Map::Small(Default::default()),
            pdi: 0, default_deduction: 0,
        };
        let mut r = row(Leverage::Cross(3));
        r.a = 1 << 63;
        assert!(!is_default(&r, [0; 20], 0, &empty));
        r.a = 0;
        r.b = 1;
        assert!(!is_default(&r, [0; 20], 0, &empty));
    }

    #[test]
    fn compare_to_empty_tier_fixture() {
        // The reused metadata probe has an empty tier fixture, so its fallback is 3.
        let meta = PerpMeta {
            universe: [MarginMode::Normal, MarginMode::NoCross].into_iter().map(|margin_mode|
                PerpAssetInfo { pad00: [0; 24], margin_table_id: 0, margin_mode,
                                sz_decimals: 0, pad1e: [0; 2] }).collect(),
            pad18: [0; 3], margin_tables: Map::Small(Default::default()),
            pdi: 0, default_deduction: 0,
        };
        let user = [1; 20];
        let iso = |raw_usd| Leverage::Isolated { leverage: 3, raw_usd };
        assert!(is_default(&row(iso(0)), user, 1, &meta));
        assert!(!is_default(&row(iso(0)), user, 0, &meta));
        assert!(!is_default(&row(Leverage::Cross(4)), user, 0, &meta));
        for tree in [false, true] {
            let rows = [(0, row(Leverage::Cross(3))), (1, row(iso(-1)))];
            let mut map = if tree { L1Map::Large(rows.into()) } else { L1Map::Small(rows.into()) };
            prune(&mut map, &user, &meta);
            assert!(!map.is_large() && map.len() == 1 && map.get(&1).is_some());
        }
    }
}
