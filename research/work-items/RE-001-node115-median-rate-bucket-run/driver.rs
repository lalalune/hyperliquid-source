//! Binary crate root: the probe is a module of the binary, as the #115 caller and its timed
//! instance are (a direct call between two codegen units). MIT.
#[path = "probe.rs"]
mod probe;

fn main() {
    probe::retain();
}
