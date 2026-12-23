use app::*;
use std::hint::black_box;
#[global_allocator]
static A: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let a = OracleUpdates {
        u: OracleKindMap(Default::default()),
        l: OracleUpdateSource::Oracle,
    };
    let b = Optional { i: Some((1, true)) };
    let _ = black_box((
        named::write(&a),
        compact::write(&a),
        named::write(&b),
        compact::write(&b),
    ));
}

#[cfg(test)]
mod cases;
