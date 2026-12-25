//! Code without a meaning. Its amount decides how rustc groups the modules into codegen units.
macro_rules! step {
    ($x:ident, $s:ident, $($n:literal)*) => {$(
        $s = $s.wrapping_mul($n * 7 + 3) ^ $x[$n];
        $x[$n + 3] = $s.rotate_left($n + 1);
    )*};
}
macro_rules! ten_steps {
    ($x:ident, $s:ident) => { step!($x, $s, 0 1 2 3 4 5 6 7 8 9) };
}
