use std::sync::LazyLock;
#[unsafe(no_mangle)]
pub fn ensure(cell: &LazyLock<[u64; 3]>) {
    LazyLock::force(cell);
}
