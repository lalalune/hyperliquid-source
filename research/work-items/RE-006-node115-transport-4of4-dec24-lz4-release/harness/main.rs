//! Both write polls in one program: in #115 they are the only two users of the compressor.
fn main() {
    body::keep();
    timed::keep();
}
