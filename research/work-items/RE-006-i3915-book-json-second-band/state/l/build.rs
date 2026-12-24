//! Writes the ballast modules: two modules of 20 straight-line functions each. They only add codegen units of a chosen
//! size, which decides how rustc merges the other units. The node's far larger crate does that with real code.
use std::fmt::Write;
const MODULES: [usize; 2] = [20, 20];
const STEPS: usize = 1000;
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let (mut text, mut keep) = (String::new(), String::new());
    for (i, n) in MODULES.into_iter().enumerate() {
        writeln!(text, "pub mod ballast_{i} {{ pub fn keep(mut x: u64) -> u64 {{ {} x }}", (0..n).map(|k| format!("x = f{k}(x);")).collect::<String>()).unwrap();
        for k in 0..n { writeln!(text, "#[inline(never)] fn f{k}(mut x: u64) -> u64 {{ {} x }}", "x = x.rotate_left(5) ^ super::seed();".repeat(STEPS)).unwrap(); }
        writeln!(text, "}}").unwrap();
        write!(keep, "x = ballast_{i}::keep(x);").unwrap();
    }
    write!(text, "#[inline(never)] pub fn seed() -> u64 {{ std::hint::black_box(3) }} pub fn ballast(mut x: u64) -> u64 {{ {keep} x }}").unwrap();
    std::fs::write(std::path::Path::new(&std::env::var("OUT_DIR").unwrap()).join("ballast.rs"), text).unwrap();
}
