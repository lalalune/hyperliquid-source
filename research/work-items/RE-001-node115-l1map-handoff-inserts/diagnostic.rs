//! MIT. Diagnostic string vector insertion at 0x3ce2d10.
#[cfg_attr(control, path = "../RE-001-node115-l1map-payload-inserts/entry.rs")]
#[cfg_attr(not(control), path = "entry.rs")]
mod l1_map;
use l1_map::L1Map;

type Messages = Vec<&'static str>;

#[unsafe(no_mangle)]
pub fn add(map: &mut L1Map<u64, Messages>, key: u64, value: Messages) -> Option<Messages> {
    map.insert(key, value)
}

pub fn keep() {
    std::hint::black_box(add as *const ());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    #[test]
    fn old_messages_are_returned_intact() {
        let mut m = L1Map::Small(VecDeque::new());
        assert_eq!(add(&mut m, u64::MAX, vec!["mark px", "oracle px"]), None);
        assert_eq!(add(&mut m, u64::MAX, vec![]), Some(vec!["mark px", "oracle px"]));
        assert_eq!(add(&mut m, u64::MAX, vec!["missing median"]), Some(vec![]));
    }

    #[test]
    fn promotion_preserves_diagnostics() {
        let mut m = L1Map::Small(VecDeque::new());
        for key in (0..64).rev() {
            assert_eq!(add(&mut m, key, vec!["mark px"]), None);
        }
        assert_eq!(add(&mut m, 7, vec!["oracle px"]), Some(vec!["mark px"]));
        assert!(matches!(m, L1Map::Small(_)));
        assert_eq!(add(&mut m, u64::MAX, vec![]), None);
        assert!(matches!(&m, L1Map::Large(t) if t.len() == 65));
        assert_eq!(add(&mut m, 7, vec![]), Some(vec!["oracle px"]));
    }
}
