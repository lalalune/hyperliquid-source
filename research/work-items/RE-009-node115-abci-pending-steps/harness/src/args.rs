//! Process arguments, read once. The callers keep only the check that they were read.
use std::sync::LazyLock;

static ARGS: LazyLock<Vec<String>> = LazyLock::new(|| std::env::args().collect());

pub fn touch() {
    LazyLock::force(&ARGS);
}
