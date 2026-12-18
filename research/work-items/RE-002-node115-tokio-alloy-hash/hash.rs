//! Reference only public transaction hashes and their typed encoders.
use alloy_consensus::{transaction::RlpEcdsaEncodableTx, TxEip1559, TxEip2930, TxEip4844, TxEip7702};
use alloy_primitives::{Signature, TxHash};
use alloy_rlp::BufMut;

pub type Hash<T> = fn(&T, &Signature, u8) -> TxHash;
pub type Signed<T> = fn(&T, &Signature, &mut dyn BufMut);
pub type Typed<T> = fn(&T, &Signature, u8, &mut dyn BufMut);

macro_rules! refs {
    ($name:ident,$signed:ident,$ty:ty) => {
        #[no_mangle]
        pub static $name: Hash<$ty> = <$ty as RlpEcdsaEncodableTx>::tx_hash_with_type;
        #[no_mangle]
        pub static $signed: Signed<$ty> = <$ty as RlpEcdsaEncodableTx>::rlp_encode_signed;
    };
}

refs!(DYNAMIC,SIGNED_DYNAMIC,TxEip1559);
refs!(ACCESS,SIGNED_ACCESS,TxEip2930);
refs!(AUTHORIZED,SIGNED_AUTHORIZED,TxEip7702);

#[no_mangle]
pub static BLOB: Hash<TxEip4844> = TxEip4844::tx_hash_with_type;
#[no_mangle]
pub static SIGNED_BLOB: Typed<TxEip4844> = TxEip4844::eip2718_encode_with_type;
