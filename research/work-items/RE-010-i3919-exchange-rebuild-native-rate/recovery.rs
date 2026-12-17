// MIT, independently authored from static node #115 observations.
#[repr(C)]
pub struct Pair {
    pub flag: usize,
    pub index: usize,
}
#[repr(C)]
pub struct Rate {
    pub present: usize,
    pub value: f64,
}
extern "C-unwind" {
    fn funding_deque_find(map: *const u8, key: *const u64) -> Pair;
    fn funding_hash(a: u64, b: u64, key: u64) -> u64;
    fn funding_probe(map: *const u8, hash: u64, key: *const u64) -> Pair;
    fn funding_bounds(index: usize, len: usize) -> !;
    fn funding_bad_clamp(low: f64, high: f64) -> !;
}
unsafe fn word(p: *const u8, o: usize) -> usize {
    p.add(o).cast::<usize>().read()
}
unsafe fn number(p: *const u8, o: usize) -> f64 {
    p.add(o).cast::<f64>().read()
}
#[inline(always)]
unsafe fn config(p: *const u8, key: u64) -> Option<f64> {
    let len = word(p, 16);
    if len == 0 {
        return None;
    }
    let entries = word(p, 8) as *const u8;
    let index = if len == 1 {
        if word(entries, 8) as u64 != key {
            return None;
        }
        0
    } else {
        let hash = funding_hash(word(p, 56) as u64, word(p, 64) as u64, key);
        let found = funding_probe(p, hash, &key);
        if found.flag & 1 == 0 {
            return None;
        }
        if found.index >= len {
            funding_bounds(found.index, len)
        }
        found.index
    };
    Some(number(entries, index * 24 + 16))
}
fn min_second(a: f64, b: f64) -> f64 {
    if a < b {
        a
    } else {
        b
    }
}
fn max_second(a: f64, b: f64) -> f64 {
    if a > b {
        a
    } else {
        b
    }
}
/// Native layouts require valid aligned pointers, sorted keys and bounded counts.
/// Hash/probe/deque helpers and panic ABI remain explicit external contracts.
#[no_mangle]
pub unsafe extern "C-unwind" fn funding_native_rate(state: *const u8, key: u64) -> Rate {
    let map = state.add(0x120);
    let capacity = word(map, 0);
    let values: *const u8;
    if capacity == 1usize << 63 {
        let mut node = word(map, 8) as *const u8;
        let mut height = word(map, 16);
        if node.is_null() {
            return Rate {
                present: 0,
                value: 0.0,
            };
        }
        loop {
            let len = node.add(0x16a).cast::<u16>().read() as usize;
            let mut index = 0;
            while index < len && key > word(node, 8 + index * 8) as u64 {
                index += 1;
            }
            if index < len && key == word(node, 8 + index * 8) as u64 {
                values = node.add(0x60 + index * 24);
                break;
            }
            if height == 0 {
                return Rate {
                    present: 0,
                    value: 0.0,
                };
            }
            height -= 1;
            node = word(node, 0x170 + index * 8) as *const u8;
        }
    } else {
        let result = funding_deque_find(map, &key);
        if result.flag & 1 != 0 || result.index >= word(map, 24) {
            return Rate {
                present: 0,
                value: 0.0,
            };
        }
        let mut physical = result.index.wrapping_add(word(map, 16));
        if physical >= capacity {
            physical = physical.wrapping_sub(capacity)
        }
        values = (word(map, 8) as *const u8).add(physical * 32 + 8);
    }
    let len = word(values, 16);
    if len == 0 {
        return Rate {
            present: 0,
            value: 0.0,
        };
    }
    let data = word(values, 8) as *const f64;
    let mut sum = -0.0;
    for i in 0..len {
        sum += data.add(i).read();
    }
    let baseline = config(state.add(0x90), key).unwrap_or(0.0001);
    let bound = config(state.add(0xd8), key).unwrap_or(number(state, 0x140));
    let mean = sum / (len as i64 as f64);
    let mut correction = baseline - mean;
    if bound.is_finite() && correction.is_finite() {
        let flipped = f64::from_bits(bound.to_bits() ^ (1u64 << 63));
        let low = min_second(bound, flipped);
        let high = max_second(flipped, bound);
        if !(low <= high) {
            funding_bad_clamp(low, high)
        }
        correction = min_second(high, max_second(low, correction));
    }
    let multiplier = config(state.add(0x48), key).unwrap_or(1.0);
    let mut value = (mean + correction) * multiplier;
    if value.is_finite() {
        value = min_second(0.04, max_second(-0.04, value));
    }
    Rate {
        present: 1,
        value: value * 0.125,
    }
}
