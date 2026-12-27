/// Build device, no claim about the node: enough code in this module to keep it a codegen unit of its own when few units are allowed.
macro_rules! weigh { ($($f:ident),*) => { $(
    #[inline(never)]
    fn $f(mut n: u64) -> u64 {
        for i in 0..black_box(9u64) {
            n = black_box(n ^ i).wrapping_mul(0x9e37_79b9).rotate_left(7);
            n = black_box(n + i).wrapping_mul(0x9e37_79b9).rotate_left(9);
            n = black_box(n | i).wrapping_mul(0x9e37_79b9).rotate_left(11);
            n = black_box(n & i).wrapping_mul(0x9e37_79b9).rotate_left(13);
            n = black_box(n - i).wrapping_mul(0x9e37_79b9).rotate_left(15);
            n = black_box(n * i).wrapping_mul(0x9e37_79b9).rotate_left(17);
        }
        n
    } )*
    pub fn weights() -> u64 { [$($f),*].into_iter().map(|f: fn(u64) -> u64| f(1)).sum() } } }
