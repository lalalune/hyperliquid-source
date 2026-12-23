//! Once initialisers whose `dyn FnMut(&OnceState)` vtables node 115 shares in layout:
//! Once::call_once and LazyLock::force wrap the user closure in a closure that captures
//! `&mut Option<F>` (8 bytes, no drop) and pass it to the Once queue as a trait object.
use std::hint::black_box;
use std::sync::LazyLock;
use std::sync::Once;

static INIT: Once = Once::new();
static TABLE: LazyLock<Vec<u64>> = LazyLock::new(|| vec![black_box(1), 2, 3]);

fn main() {
    INIT.call_once(|| println!("init"));
    black_box(TABLE.len());
}
