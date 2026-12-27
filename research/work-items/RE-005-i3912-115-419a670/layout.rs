// MIT. Compile only. These projections exercise the host-independent target layout.
pub struct Pair(String, String);
pub struct UnvalidatedCollection<T>(T);

#[no_mangle]
pub static ROW_BYTES: [usize; 2] = [
    size_of::<Pair>(),
    size_of::<(Pair, [String; 2])>(),
];

#[no_mangle]
pub fn rows(x: &UnvalidatedCollection<Vec<Pair>>) -> &[Pair] {
    &x.0
}

#[no_mangle]
pub fn fields(x: &Pair) -> (&str, &str) {
    (&x.0, &x.1)
}
