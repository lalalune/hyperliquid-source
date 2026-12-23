//! Flat continuation of the level ring loop at 0x518e870.
use crate::Row;
use crate::append::AppendError;
use crate::consume::Threshold;
use crate::flat::{Key, Map, locate};

fn remove_ready(map: &mut Map, key: Key) {
    let Ok(index) = locate(map, &key) else {
        return;
    };
    map.remove(index);
    // 0x518ebbb..0x518ebc4 uses opposite operand order for the tie.
    while let Some(&(front, _)) = map.front() {
        if key.1 > front.1 || (key.1 == front.1 && front.0 > key.0) {
            break;
        }
        map.pop_front();
    }
}

/// Consume ready rows in physical ring order, including map misses.
/// Requires the sorted flat representation described by flat::locate.
/// Stops before the first unready row, even if later rows would pass.
pub fn drain(
    rows: &[Row],
    head: &mut usize,
    length: &mut usize,
    threshold: Threshold,
    map: &mut Map,
) -> Result<(), AppendError> {
    while let Some(bytes) = threshold.pop(rows, head, length)? {
        let first = u64::from_le_bytes(bytes[..8].try_into().unwrap());
        let second = u32::from_le_bytes(bytes[8..].try_into().unwrap());
        remove_ready(map, Key(first, second));
    }
    Ok(())
}

#[test]
fn miss_then_hit_then_stop() {
    let mut rows = [[0; 32]; 4];
    rows[3][0] = 2;
    rows[0][0] = 3;
    rows[1][0] = 4;
    rows[1][16..20].copy_from_slice(&((1970u32 << 13) | 16).to_le_bytes());
    rows[1][20] = 1;
    let mut map = Map::from([(Key(1, 0), 7), (Key(3, 0), 0), (Key(4, 0), 8)]);
    let t = Threshold {
        limit: 0,
        offset: 0,
    };
    let (mut h, mut n) = (3, 4);
    drain(&rows, &mut h, &mut n, t, &mut map).unwrap();
    assert_eq!((h, n), (1, 2));
    assert_eq!(map, [(Key(4, 0), 8)]);
    h = 4;
    assert!(drain(&rows, &mut h, &mut n, t, &mut map).is_err());
    assert_eq!((h, n), (4, 2));
    assert_eq!(map, [(Key(4, 0), 8)]);
}
