// Stand-in for the first-party context built by node 115 0x15a02d0 (0xc8 bytes). MIT.
pub struct Foo {
    pub a: std::sync::Arc<u64>,
    pub w: [u64; 24],
}
#[inline(never)]
pub fn new(b: bool) -> Foo {
    Foo { a: std::sync::Arc::new(b as u64), w: [std::hint::black_box(0); 24] }
}
