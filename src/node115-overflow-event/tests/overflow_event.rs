//! Behaviour of the node #115 checked-arithmetic event recorder (0x4524e40) and
//! the adaptive map behind it (0x3cded00 thresholds: 64 up, below 32 down).

use node115_overflow_event::adaptive_map::AdaptiveMap;
use node115_overflow_event::overflow_event::{Kind, last_site, overflow_event, reset};

#[test]
fn small_map_promotes_at_sixty_four_new_keys() {
    let mut m = AdaptiveMap::new();
    for k in 0u32..64 {
        assert_eq!(m.insert(k, k * 10), None);
    }
    assert!(!m.is_large());
    assert_eq!(m.insert(3, 31), Some(30));
    assert!(!m.is_large(), "replacing an existing key does not promote");
    assert_eq!(m.insert(64, 640), None);
    assert!(m.is_large());
    assert_eq!(m.len(), 65);
    assert_eq!(m.get(&3), Some(&31));
}

#[test]
fn large_map_demotes_below_thirty_two() {
    let mut m = AdaptiveMap::new();
    for k in 0u32..65 {
        m.insert(k, k);
    }
    assert!(m.is_large());
    if let AdaptiveMap::Large(map) = &mut m {
        map.retain(|k, _| *k < 31);
    }
    assert_eq!(m.insert(100, 1), None);
    assert!(!m.is_large());
    assert_eq!(m.len(), 32);
    assert_eq!(m.get(&100), Some(&1));
    assert_eq!(m.get(&5), Some(&5));
}

#[test]
fn recorder_keeps_latest_site_per_kind_until_reset() {
    assert_eq!(last_site(Kind::K10), None);
    overflow_event(Kind::K10);
    let first = last_site(Kind::K10).unwrap();
    assert!(first.file.ends_with("overflow_event.rs"));
    overflow_event(Kind::K10);
    let second = last_site(Kind::K10).unwrap();
    assert_eq!(second.line, first.line + 3);
    assert_eq!(last_site(Kind::K11), None);
    reset();
    assert_eq!(last_site(Kind::K10), None);
}
