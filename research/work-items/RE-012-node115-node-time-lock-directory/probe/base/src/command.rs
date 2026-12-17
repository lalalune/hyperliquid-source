use crate::filler;
use std::sync::LazyLock;

/// The target initializer 0x1568de0 joins the process arguments.
static COMMAND: LazyLock<String> = LazyLock::new(|| std::env::args().collect());

pub fn command() -> &'static str {
    &COMMAND
}

filler!(f0 3 f1 4 f2 5 f3 6 f4 7 f5 8 f6 9 f7 10 f8 11 f9 12);
