use std::sync::LazyLock;

/// Stand-in for the lazy value at 0x64f01c0, which 0x1568de0 fills.
static BUILD_MODE: LazyLock<String> = LazyLock::new(|| std::env::args().collect());

pub fn force() {
    LazyLock::force(&BUILD_MODE);
}

crate::filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
