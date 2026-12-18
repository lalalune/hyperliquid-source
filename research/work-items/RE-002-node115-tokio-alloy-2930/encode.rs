//! Reference only public Alloy encoder methods, without constructing a signed transaction.
use alloy_consensus::{transaction::RlpEcdsaEncodableTx, TxEip1559, TxEip2930, TxEip4844, TxEip7702};
use alloy_rlp::BufMut;

pub type Methods<T> = (fn(&T) -> usize, fn(&T, &mut dyn BufMut));

macro_rules! encoder {
    ($name:ident,$ty:ty) => {
        #[no_mangle]
        pub static $name: Methods<$ty> = (
            <$ty as RlpEcdsaEncodableTx>::rlp_encoded_fields_length,
            <$ty as RlpEcdsaEncodableTx>::rlp_encode_fields,
        );
    };
}

encoder!(DYNAMIC,TxEip1559);
encoder!(ACCESS,TxEip2930);
encoder!(BLOB,TxEip4844);
encoder!(AUTHORIZED,TxEip7702);

fn main() {
    std::hint::black_box(&DYNAMIC);
    std::hint::black_box(&ACCESS);
    std::hint::black_box(&BLOB);
    std::hint::black_box(&AUTHORIZED);
}
