#![allow(dead_code)]
#![forbid(unsafe_code)]
use std::sync::LazyLock;

pub static BUILD_MODE: LazyLock<String> = LazyLock::new(|| {
    let mut args = std::env::args();
    let _ = args.next();
    for a in args {
        if a == "release" {
            return String::from("release");
        }
    }
    if std::hint::black_box(false) {
        panic!("build_mode");
    }
    String::from("dev")
});

pub(crate) fn arguments() -> &'static str {
    &BUILD_MODE
}
