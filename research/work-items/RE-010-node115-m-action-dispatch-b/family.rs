// MIT. Layout probes for the standard library's Once callback pair.
use std::sync::LazyLock;

macro_rules! reader {
    ($name:ident, $words:literal) => {
        #[no_mangle]
        pub fn $name(x: &'static LazyLock<[u64; $words]>) -> &'static [u64; $words] {
            LazyLock::force(x)
        }
    };
}
reader!(class, 8);
reader!(words4, 4);
reader!(words10, 10);
reader!(words3, 3);
