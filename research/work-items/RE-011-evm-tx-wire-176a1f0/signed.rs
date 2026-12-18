// MIT. Signed envelopes, with unresolved per-type hash computations.
pub struct Signature {
    pub y_parity: bool,
    pub r: U256,
    pub s: U256,
}
pub struct Signed<T> {
    pub tx: T,
    pub signature: Signature,
    pub hash: std::sync::OnceLock<B256>,
}
// Only the caller is compared. The declarations are never linked or called.
pub trait HashInput: Sized {
    fn compute(input: &Signed<Self>) -> B256;
}
macro_rules! hash_boundary {
    ($kind:ty, $hash:ident) => {
        impl HashInput for $kind {
            fn compute(input: &Signed<Self>) -> B256 {
                extern "Rust" {
                    fn $hash(input: &Signed<$kind>) -> B256;
                }
                unsafe { $hash(input) }
            }
        }
    };
}
hash_boundary!(TxLegacy, legacy_hash);
hash_boundary!(TxEip2930, eip2930_hash);
hash_boundary!(TxEip1559, eip1559_hash);
hash_boundary!(TxEip4844, eip4844_hash);
hash_boundary!(TxEip7702Node, eip7702_hash);

impl<T: HashInput> Signed<T> {
    #[inline]
    fn into_parts(self) -> (T, Signature, B256) {
        let h = *self.hash.get_or_init(|| T::compute(&self));
        (self.tx, self.signature, h)
    }
}
pub struct TransactionSignedWire {
    pub signature: Signature,
    pub transaction: TransactionWire,
}
pub enum TransactionSigned {
    Legacy(Signed<TxLegacy>),
    Eip2930(Signed<TxEip2930>),
    Eip1559(Signed<TxEip1559>),
    Eip4844(Signed<TxEip4844>),
    Eip7702(Signed<TxEip7702Node>),
}
#[no_mangle]
pub fn from_signed(t: TransactionSigned) -> TransactionSignedWire {
    match t {
        TransactionSigned::Legacy(t) => {
            let (tx, signature, _) = t.into_parts();
            TransactionSignedWire {
                signature,
                transaction: TransactionWire::Legacy(tx.into()),
            }
        }
        TransactionSigned::Eip2930(t) => {
            let (tx, signature, _) = t.into_parts();
            TransactionSignedWire {
                signature,
                transaction: TransactionWire::Eip2930(tx.into()),
            }
        }
        TransactionSigned::Eip1559(t) => {
            let (tx, signature, _) = t.into_parts();
            TransactionSignedWire {
                signature,
                transaction: TransactionWire::Eip1559(tx.into()),
            }
        }
        TransactionSigned::Eip4844(t) => {
            let (tx, signature, _) = t.into_parts();
            TransactionSignedWire {
                signature,
                transaction: TransactionWire::Eip4844(tx.into()),
            }
        }
        TransactionSigned::Eip7702(t) => {
            let (tx, signature, _) = t.into_parts();
            TransactionSignedWire {
                signature,
                transaction: TransactionWire::Eip7702(tx.into()),
            }
        }
    }
}
const _: () = {
    assert!(size_of::<TransactionSigned>() == 336);
    assert!(size_of::<TransactionSignedWire>() == 304);
};
