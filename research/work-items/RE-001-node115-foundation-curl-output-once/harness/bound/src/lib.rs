use node115_base::curl::{Temporary, WaitSpec};
use std::hint::black_box;

pub struct Temp;

impl Temporary for Temp {
    #[inline(never)]
    fn suffix() -> String {
        black_box(String::new as fn() -> String)()
    }
    fn remove(path: &str) -> anyhow::Result<bool> {
        remove_file_if_exists(path)
    }
}

/// Stands in for node 115 0x1502b80 (base::fu remove_file_if_exists).
#[inline(never)]
pub fn remove_file_if_exists(path: &str) -> anyhow::Result<bool> {
    Ok(black_box(path).is_empty())
}

/// Stands in for node 115 0x1536720 (command output reader).
#[inline(never)]
pub fn read(spec: WaitSpec) -> anyhow::Result<String> {
    black_box(spec);
    if black_box(false) {
        panic!()
    }
    black_box(Ok(String::new()))
}
