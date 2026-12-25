//! Not part of the comparison. Enough `Vec::with_capacity` instances give that code its own codegen
//! unit. The withdrawals copy then has no capacity overflow check, as in the node.
#[inline(never)]
fn keep<T>(value: T) {
    std::hint::black_box(value);
}

macro_rules! capacity_ballast {
    ($($n:literal)*) => {$(
        keep(Vec::<[u16; $n]>::with_capacity as fn(usize) -> Vec<[u16; $n]>);
    )*};
}

#[inline(never)]
pub fn capacities() {
    capacity_ballast!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20
        21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40);
}
