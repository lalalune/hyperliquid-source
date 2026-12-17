use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::hint::black_box;
use std::net::IpAddr;

#[global_allocator]
static ALLOCATOR: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

#[derive(Clone, Copy, Eq, PartialEq)]
struct Key20([u8; 20]);

impl Hash for Key20 {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write(&self.0);
    }
}

#[derive(Default)]
struct Usage {
    _amount: u64,
    _requests: u64,
}

#[repr(C)]
struct Limits<K> {
    _prefix: [u64; 37],
    usage: HashMap<K, Usage>,
}

#[inline(never)]
fn collect<K: Eq + Hash>(table: &Limits<K>, limits: &HashMap<K, u64>) {
    let rows: Vec<_> = limits
        .iter()
        .map(|(key, limit)| table.usage.get(key).map(|row| (key, limit, row)))
        .collect();
    drop(rows);
}

fn main() {
    black_box(collect::<Key20> as *const ());
    black_box(collect::<IpAddr> as *const ());
}
