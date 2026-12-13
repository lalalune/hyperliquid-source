extern crate ruint;
type Word<const N: usize> = ruint::Uint<N, 4>;
#[no_mangle]
pub fn caller(a: Word<256>, b: Word<256>) -> Word<256> {
    let (r, c) = a.overflowing_add(b);
    if c {
        Word::<256>::MAX
    } else {
        r
    }
}
#[no_mangle]
pub fn short(a: Word<255>, b: Word<255>) -> Word<255> {
    let (r, c) = a.overflowing_add(b);
    if c {
        Word::<255>::MAX
    } else {
        r
    }
}
