// Independently authored MIT. Abstract allocator boundary; no captured code.
use std::io::{self, BufRead};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Layout { buckets: u64, control: u64, bytes: u64, capacity: u64 }
fn plan(cap: u64, stride: u64) -> Option<Layout> {
    let buckets = if cap < 4 { 4 } else if cap < 15 { (cap & 8) + 8 }
        else { cap.checked_mul(8)?.checked_div(7)?.checked_next_power_of_two()? };
    let control = buckets.checked_mul(stride)?.checked_add(15)? & !15;
    let bytes = control.checked_add(buckets)?.checked_add(16)?;
    if bytes > (i64::MAX as u64 - 15) { return None; }
    let capacity = if buckets <= 8 { buckets - 1 } else { buckets / 8 * 7 };
    Some(Layout { buckets, control, bytes, capacity })
}
// Covers all reachable helper outcomes. The backend is represented by null/fresh,
// and addresses by allocation-relative offsets. Panic/error handler bodies are
// boundary events. Undefined ABI words are intentionally not represented.
fn helper(cap: u64, stride: u64, infallible: bool, null: bool) -> String {
    let Some(p) = plan(cap, stride) else {
        return format!("{} 0 0 0 0 0 0", if infallible { "panic" } else { "overflow" });
    };
    if null {
        return format!("{} 16 {} 0 0 0 1", if infallible { "alloc_handler" } else { "alloc_error" }, p.bytes);
    }
    // one allocation and one memset; no payload initialization.
    format!("ok {} {} {} {} {} 2", p.buckets - 1, p.control, p.bytes, p.capacity, p.buckets + 16)
}
fn main() {
    for line in io::stdin().lock().lines() {
        let v: Vec<u64> = line.unwrap().split_whitespace().map(|x| x.parse().unwrap()).collect();
        assert_eq!(v.len(), 4);
        println!("{}", helper(v[0], v[1], v[2] != 0, v[3] != 0));
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn storage_limit_and_layout() {
        let cap = 7u64 << 53;
        let p = plan(cap, 104).unwrap();
        assert_eq!(p.buckets, 1 << 56);
        assert_eq!(p.bytes, 105 * (1u64 << 56) + 16);
        assert!(plan(cap + 1, 104).is_none());
        for k in 2..=56 {
            let b = 1u64 << k;
            let c = if b <= 8 { b - 1 } else { b / 8 * 7 };
            let p = plan(c, 104).unwrap();
            assert_eq!(p.buckets, b);
            assert_eq!(p.control, b * 104);
            assert_eq!(p.bytes, b * 105 + 16);
            assert!(std::alloc::Layout::from_size_align(p.bytes as usize, 16).is_ok());
            // Last 104-byte row starts at allocation base; no overlap with controls.
            assert_eq!(p.control - b * 104, 0);
            assert_eq!(p.control + b + 16, p.bytes);
        }
    }
    #[test] fn error_contract() {
        assert_eq!(helper(u64::MAX, 104, false, false), "overflow 0 0 0 0 0 0");
        assert_eq!(helper(u64::MAX, 104, true, false), "panic 0 0 0 0 0 0");
        assert_eq!(helper(1, 104, false, true), "alloc_error 16 436 0 0 0 1");
        assert_eq!(helper(1, 104, true, true), "alloc_handler 16 436 0 0 0 1");
        assert_eq!(helper(1, 104, false, false), "ok 3 416 436 3 20 2");
    }
}
