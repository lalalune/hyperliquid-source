#![deny(unsafe_op_in_unsafe_fn)]
//! Stand-in Ethereum primitive and transaction types (layout model only). MIT.
use std::sync::atomic::AtomicPtr;

pub struct Vtable {
    pub clone: fn(&AtomicPtr<()>, *const u8, usize) -> Bytes,
    pub to_vec: fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub to_mut: fn(&AtomicPtr<()>, *const u8, usize) -> Vec<u8>,
    pub is_unique: fn(&AtomicPtr<()>) -> bool,
    pub drop: fn(&mut AtomicPtr<()>, *const u8, usize),
}

pub struct Bytes {
    ptr: *const u8,
    len: usize,
    data: AtomicPtr<()>,
    vtable: &'static Vtable,
}
impl Drop for Bytes {
    #[inline]
    fn drop(&mut self) {
        (self.vtable.drop)(&mut self.data, self.ptr, self.len)
    }
}

type Address = [u8; 20];
type B256 = [u8; 32];
type U256 = [u64; 4];
pub struct AccessListItem {
    pub address: Address,
    pub keys: Vec<B256>,
}
pub struct AccessList(pub Vec<AccessListItem>);
pub enum TxKind {
    Create,
    Call(Address),
}
#[repr(C)]
pub struct SignedAuthorization {
    pub chain_id: U256,
    pub nonce: u64,
    pub address: Address,
    pub r: U256,
    pub s: U256,
    pub y_parity: u64,
}
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    pub nonce: u64,
    pub r: U256,
    pub s: U256,
    pub y_parity: u8,
}
impl From<SignedAuthorization> for SignedAuthorizationWire {
    fn from(x: SignedAuthorization) -> Self {
        SignedAuthorizationWire {
            chain_id: x.chain_id,
            address: x.address,
            nonce: x.nonce,
            r: x.r,
            s: x.s,
            y_parity: x.y_parity.try_into().unwrap(),
        }
    }
}
// Keep the shared signed/unsigned collection out of the signed dispatch.
#[no_mangle]
pub fn authorization_list_wire(x: Vec<SignedAuthorization>) -> Vec<SignedAuthorizationWire> {
    x.into_iter().map(Into::into).collect()
}

// These four variants retain every field, including the owned buffers.
macro_rules! passthrough {
    ($node:ident, $wire:ident, $($field:ident: $ty:ty),+ $(,)?) => {
        pub struct $node { $(pub $field: $ty),+ }
        pub struct $wire { $(pub $field: $ty),+ }
        impl From<$node> for $wire {
            #[inline]
            fn from(tx: $node) -> Self {
                Self { $($field: tx.$field),+ }
            }
        }
    };
}

passthrough!(TxLegacy, TxLegacyWire,
    chain_id: Option<u64>,
    nonce: u64,
    gas_price: u128,
    gas_limit: u64,
    to: TxKind,
    value: U256,
    input: Bytes,
);
passthrough!(TxEip2930, TxEip2930Wire,
    chain_id: u64,
    nonce: u64,
    gas_price: u128,
    gas_limit: u64,
    to: TxKind,
    value: U256,
    access_list: AccessList,
    input: Bytes,
);
passthrough!(TxEip1559, TxEip1559Wire,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: TxKind,
    value: U256,
    access_list: AccessList,
    input: Bytes,
);
passthrough!(TxEip4844, TxEip4844Wire,
    chain_id: u64,
    nonce: u64,
    gas_limit: u64,
    max_fee_per_gas: u128,
    max_priority_fee_per_gas: u128,
    to: Address,
    value: U256,
    access_list: AccessList,
    blob_versioned_hashes: Vec<B256>,
    max_fee_per_blob_gas: u128,
    input: Bytes,
);
pub struct TxEip7702 {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorization>,
    pub input: Bytes,
}
pub struct TxEip7702Wire {
    pub chain_id: u64,
    pub nonce: u64,
    pub gas_limit: u64,
    pub max_fee_per_gas: u128,
    pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}
impl From<TxEip7702> for TxEip7702Wire {
    #[inline]
    fn from(tx: TxEip7702) -> Self {
        let TxEip7702 {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            access_list,
            authorization_list,
            input,
        } = tx;
        Self {
            chain_id,
            nonce,
            gas_limit,
            max_fee_per_gas,
            max_priority_fee_per_gas,
            to,
            value,
            access_list,
            authorization_list: authorization_list.into_iter().map(Into::into).collect(),
            input,
        }
    }
}
pub enum Wire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}
use std::sync::OnceLock;
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub y_parity: bool,
}
pub struct Signed<T> {
    pub tx: T,
    pub signature: Signature,
    pub hash: OnceLock<B256>,
}
pub struct SignedWire {
    pub signature: Signature,
    pub transaction: Wire,
}
pub trait TxHash {
    fn hash(&self, sig: &Signature) -> B256;
}
impl<T: TxHash> Signed<T> {
    fn compute(&self) -> B256 {
        self.tx.hash(&self.signature)
    }
    #[inline]
    fn into_parts(self) -> (T, Signature, B256) {
        let hash = *self.hash.get_or_init(|| self.compute());
        (self.tx, self.signature, hash)
    }
}

// Hash functions are unresolved boundaries of this static comparison.
// Tests supply an observable callback instead of linking a hash implementation.
macro_rules! hash_boundary {
    ($tx:ty, $name:ident) => {
        impl TxHash for $tx {
            fn hash(&self, sig: &Signature) -> B256 {
                #[cfg(not(test))]
                {
                    extern "Rust" {
                        fn $name(tx: &$tx, sig: &Signature) -> B256;
                    }
                    // Any linked provider must accept the live borrows with this Rust ABI.
                    unsafe { $name(self, sig) }
                }
                #[cfg(test)]
                tests::observe_hash(sig)
            }
        }
    };
}
hash_boundary!(TxLegacy, hash_legacy);
hash_boundary!(TxEip2930, hash_2930);
hash_boundary!(TxEip1559, hash_1559);
hash_boundary!(TxEip4844, hash_4844);
hash_boundary!(TxEip7702, hash_7702);
pub enum Envelope {
    Legacy(Signed<TxLegacy>),
    Eip2930(Signed<TxEip2930>),
    Eip1559(Signed<TxEip1559>),
    Eip4844(Signed<TxEip4844>),
    Eip7702(Signed<TxEip7702>),
}
#[no_mangle]
pub fn signed(input: Envelope) -> SignedWire {
    match input {
        Envelope::Legacy(s) => {
            let (tx, signature, _) = s.into_parts();
            SignedWire {
                signature,
                transaction: Wire::Legacy(tx.into()),
            }
        }
        Envelope::Eip2930(s) => {
            let (tx, signature, _) = s.into_parts();
            SignedWire {
                signature,
                transaction: Wire::Eip2930(tx.into()),
            }
        }
        Envelope::Eip1559(s) => {
            let (tx, signature, _) = s.into_parts();
            SignedWire {
                signature,
                transaction: Wire::Eip1559(tx.into()),
            }
        }
        Envelope::Eip4844(s) => {
            let (tx, signature, _) = s.into_parts();
            SignedWire {
                signature,
                transaction: Wire::Eip4844(tx.into()),
            }
        }
        Envelope::Eip7702(s) => {
            let (tx, signature, _) = s.into_parts();
            SignedWire {
                signature,
                transaction: Wire::Eip7702(tx.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::mem::{offset_of, size_of};
    thread_local! {
        static HASH_CALLS: Cell<u32> = const { Cell::new(0) };
        static DROPS: Cell<u32> = const { Cell::new(0) };
    }

    pub(super) fn observe_hash(sig: &Signature) -> B256 {
        HASH_CALLS.set(HASH_CALLS.get() + 1);
        assert!(sig.y_parity);
        [42; 32]
    }
    fn envelope(parity: u64, cached: bool) -> Envelope {
        static OPS: Vtable = Vtable {
            clone: |_, _, _| unreachable!(),
            to_vec: |_, _, _| unreachable!(),
            to_mut: |_, _, _| unreachable!(),
            is_unique: |_| unreachable!(),
            drop: |_, _, _| DROPS.set(DROPS.get() + 1),
        };
        let tx = TxEip7702 {
            chain_id: 1,
            nonce: u64::MAX,
            gas_limit: 2,
            max_fee_per_gas: u128::MAX,
            max_priority_fee_per_gas: 3,
            to: [4; 20],
            value: [5; 4],
            access_list: AccessList(vec![AccessListItem {
                address: [6; 20],
                keys: vec![[7; 32]],
            }]),
            authorization_list: vec![SignedAuthorization {
                chain_id: [8; 4],
                nonce: 9,
                address: [10; 20],
                r: [11; 4],
                s: [12; 4],
                y_parity: parity,
            }],
            input: Bytes {
                ptr: std::ptr::null(),
                len: 0,
                data: AtomicPtr::default(),
                vtable: &OPS,
            },
        };
        Envelope::Eip7702(Signed {
            tx,
            signature: Signature {
                r: [13; 4],
                s: [14; 4],
                y_parity: true,
            },
            hash: if cached {
                OnceLock::from([99; 32])
            } else {
                OnceLock::new()
            },
        })
    }

    #[test]
    fn strides_and_signed_payload_sizes() {
        assert_eq!((size_of::<Envelope>(), size_of::<SignedWire>()), (336, 304));
        assert_eq!(offset_of!(SignedWire, signature), 0xe0);
        assert_eq!(
            [
                size_of::<Signed<TxLegacy>>(),
                size_of::<Signed<TxEip2930>>(),
                size_of::<Signed<TxEip1559>>(),
                size_of::<Signed<TxEip4844>>(),
                size_of::<Signed<TxEip7702>>()
            ],
            [256, 272, 288, 320, 304]
        );
    }

    #[test]
    fn cold_and_warm_caches_emit_same_fields() {
        for cached in [false, true] {
            HASH_CALLS.set(0);
            DROPS.set(0);
            let out = signed(envelope(255, cached));
            assert_eq!(HASH_CALLS.get(), u32::from(!cached));
            assert_eq!(
                (out.signature.r, out.signature.s, out.signature.y_parity),
                ([13; 4], [14; 4], true)
            );
            let Wire::Eip7702(tx) = out.transaction else {
                panic!()
            };
            assert_eq!(
                (tx.max_fee_per_gas, tx.nonce, tx.to),
                (u128::MAX, u64::MAX, [4; 20])
            );
            assert_eq!(tx.authorization_list[0].y_parity, 255);
            assert_eq!(tx.access_list.0[0].keys, [[7; 32]]);
            assert_eq!(DROPS.get(), 0);
            drop(tx);
            assert_eq!(DROPS.get(), 1);
        }
    }

    #[test]
    fn hash_precedes_narrowing_and_cleanup() {
        for cached in [false, true] {
            HASH_CALLS.set(0);
            DROPS.set(0);
            assert!(std::panic::catch_unwind(|| signed(envelope(256, cached))).is_err());
            assert_eq!(HASH_CALLS.get(), u32::from(!cached));
            assert_eq!(DROPS.get(), 1);
        }
    }
}
