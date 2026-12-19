// MIT. Probe for <&anyhow::Error as core::fmt::Display>::fmt, the function that
// format_args!("{}", e) uses when e: &anyhow::Error.
use std::fmt::Write;

#[inline(never)]
fn render(e: &anyhow::Error, out: &mut String) {
    let _ = write!(out, "{}", e);
}

fn main() {
    let e = anyhow::anyhow!("probe {}", std::env::args().count());
    let mut out = String::new();
    render(&e, &mut out);
    println!("{}", out);
}
