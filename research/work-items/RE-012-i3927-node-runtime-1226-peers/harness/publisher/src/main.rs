//! Compiled for comparison with node #115, never run.
mod publisher;

fn main() {
    std::hint::black_box(publisher::users());
}
