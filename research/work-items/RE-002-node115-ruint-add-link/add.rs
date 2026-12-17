extern crate ruint;
type Word<const N: usize> = ruint::Uint<N, 4>;
#[no_mangle]
pub static FOUR: fn(Word<256>, Word<256>) -> (Word<256>, bool) = Word::<256>::overflowing_add;
#[no_mangle]
pub static SHORT: fn(Word<255>, Word<255>) -> (Word<255>, bool) = Word::<255>::overflowing_add;
