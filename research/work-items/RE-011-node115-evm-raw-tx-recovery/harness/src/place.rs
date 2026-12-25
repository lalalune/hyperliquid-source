//! Compiled only for the second copy, `0x5ae6250`. rustc compiles a trait method in the unit of its self type and merges
//! the smallest units first. Nothing here is compared.
use alloy_consensus::{EthereumTxEnvelope, TxEip1559, TxEip2930, TxEip4844, TxEip7702, TxLegacy};
use std::hint::black_box;

/// Makes the units of the five transaction types the largest. The decoder, the envelope, `Signed` and the `Vec` drops
/// then share one of the remaining units.
trait Fill {
    fn fill<T>();
}
macro_rules! times_500 { ($($x:literal)*) => { $(times_500!(@ $x);)* }; (@ $x:literal) => { times_500!(@@
    $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x
    $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x $x) };
    (@@ $($x:literal)*) => { $(black_box($x);)* } }
macro_rules! fill { ($($t:ty)*) => { $(impl Fill for $t {
    #[inline(never)]
    fn fill<T>() {
        times_500!(0 0 0 0 0 0 0 0 0 0);
    }
})* } }
fill!(TxLegacy TxEip2930 TxEip1559 TxEip4844 TxEip7702);

/// A second user of two drops in the unit of the envelope. With one user, each drop is merged into the drop of the signed
/// transaction before that is considered for inlining.
trait Drops {
    fn drops<T>();
}
impl Drops for EthereumTxEnvelope<TxEip4844> {
    #[inline(never)]
    fn drops<T>() {
        black_box(std::ptr::drop_in_place::<TxEip2930> as *const ());
        black_box(std::ptr::drop_in_place::<TxEip1559> as *const ());
    }
}

pub fn keep() {
    black_box(<TxLegacy as Fill>::fill::<u8> as *const ());
    black_box(<TxEip2930 as Fill>::fill::<u8> as *const ());
    black_box(<TxEip1559 as Fill>::fill::<u8> as *const ());
    black_box(<TxEip4844 as Fill>::fill::<u8> as *const ());
    black_box(<TxEip7702 as Fill>::fill::<u8> as *const ());
    black_box(<EthereumTxEnvelope<TxEip4844> as Drops>::drops::<u8> as *const ());
}
