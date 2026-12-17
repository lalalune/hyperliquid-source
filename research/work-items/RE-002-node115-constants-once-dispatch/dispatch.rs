use std::sync::LazyLock;

// Only the copy size and alignment are relevant to this dispatch probe.
pub fn force(cell: &LazyLock<[u64; 10]>) -> &[u64; 10] {
    LazyLock::force(cell)
}
