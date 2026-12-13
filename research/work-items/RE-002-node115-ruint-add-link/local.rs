extern crate ruint;
type Word<const N: usize> = ruint::Uint<N, 4>;
#[inline(never)]
fn checked<const N: usize>(a: Word<N>, b: Word<N>) -> (Word<N>, bool) {
    a.overflowing_add(b)
}
#[no_mangle]
pub fn caller(a: Word<256>, b: Word<256>) -> Word<256> {
    let (r, c) = checked(a, b);
    if c {
        Word::<256>::MAX
    } else {
        r
    }
}
#[no_mangle]
pub fn short(a: Word<255>, b: Word<255>) -> Word<255> {
    let (r, c) = checked(a, b);
    if c {
        Word::<255>::MAX
    } else {
        r
    }
}
