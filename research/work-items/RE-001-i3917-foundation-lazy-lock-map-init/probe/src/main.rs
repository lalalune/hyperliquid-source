use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::LazyLock;

static LOCKS: LazyLock<RwLock<HashMap<u64, String>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

fn main() {
    support::touch();
    let n = std::hint::black_box(7u64);
    LOCKS.write().insert(n, String::new());
    std::hint::black_box(LOCKS.read().len());
}
