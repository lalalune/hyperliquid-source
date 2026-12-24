//! Not part of the comparison. Enough `OnceCell::clone` instances give that code its own codegen
//! unit, so the cell clone is still a call when the block clone's unit is first optimized. That
//! decides whether the cloned hash is written before or after the header.
use once_cell::sync::OnceCell;

#[inline(never)]
fn keep<T>(value: T) {
    std::hint::black_box(value);
}

macro_rules! cell_ballast {
    ($($n:literal)*) => {$(
        keep(<OnceCell<[u16; $n]> as Clone>::clone as fn(&OnceCell<[u16; $n]>) -> OnceCell<[u16; $n]>);
    )*};
}

#[inline(never)]
pub fn cells() {
    cell_ballast!(1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20
        21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38 39 40
        41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60
        61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80);
}
