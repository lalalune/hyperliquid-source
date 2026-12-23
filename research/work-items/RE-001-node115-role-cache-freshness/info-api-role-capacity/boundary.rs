#![allow(dead_code)]
mod role_cache;
use role_cache::RoleCache;

fn key(i: u64) -> [u8; 20] {
    let mut bytes = [0; 20];
    bytes[12..].copy_from_slice(&i.to_be_bytes());
    bytes
}

fn main() {
    let capacity: u64 = std::env::args().nth(1).unwrap().parse().unwrap();
    let cache = RoleCache::default();
    let value = [1; 41];
    assert_eq!(cache.peek(key(0)), None);
    for i in 0..capacity {
        assert_eq!(cache.put(key(i), value), None);
    }
    assert_eq!(cache.peek(key(0)), Some(value), "early eviction");
    assert_eq!(cache.put(key(0), [2; 41]), Some(value));
    assert_eq!(cache.peek(key(1)), Some(value));
    assert_eq!(cache.put(key(capacity), value), None);
    assert_eq!(cache.peek(key(1)), None, "late eviction");
    assert_eq!(cache.peek(key(0)), Some([2; 41]));
    for i in 2..=capacity {
        assert_eq!(cache.peek(key(i)), Some(value));
    }
    println!("verified {capacity} users, replacement at limit and every key after overflow");
}
