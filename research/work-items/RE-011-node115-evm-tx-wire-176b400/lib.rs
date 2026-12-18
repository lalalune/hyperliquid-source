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
// The signed and unsigned paths both need this collection.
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
            #[inline(always)]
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
    #[inline(always)]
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
pub enum Input {
    Legacy(TxLegacy),
    Eip2930(TxEip2930),
    Eip1559(TxEip1559),
    Eip4844(TxEip4844),
    Eip7702(TxEip7702),
}
pub enum Wire {
    Legacy(TxLegacyWire),
    Eip2930(TxEip2930Wire),
    Eip1559(TxEip1559Wire),
    Eip4844(TxEip4844Wire),
    Eip7702(TxEip7702Wire),
}
#[no_mangle]
pub fn wire(tx: Input) -> Wire {
    match tx {
        Input::Legacy(tx) => Wire::Legacy(tx.into()),
        Input::Eip2930(tx) => Wire::Eip2930(tx.into()),
        Input::Eip1559(tx) => Wire::Eip1559(tx.into()),
        Input::Eip4844(tx) => Wire::Eip4844(tx.into()),
        Input::Eip7702(tx) => Wire::Eip7702(tx.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn layout_at_collection_boundary() {
        assert_eq!(size_of::<SignedAuthorization>(), 0x88);
        assert_eq!(size_of::<SignedAuthorizationWire>(), 0x80);
        assert_eq!(offset_of!(SignedAuthorizationWire, y_parity), 0x7c);
        // Offsets relative to the payload, following a 16-byte enum prefix.
        assert_eq!(offset_of!(TxEip7702, input), 0x20);
        assert_eq!(offset_of!(TxEip7702, access_list), 0x78);
        assert_eq!(offset_of!(TxEip7702, authorization_list), 0x90);
        assert_eq!(offset_of!(TxEip7702Wire, authorization_list), 0x90);
        assert_eq!(offset_of!(TxEip7702Wire, to), 0xa8);
    }

    fn authorization(parity: u64) -> SignedAuthorization {
        SignedAuthorization {
            chain_id: [1; 4],
            address: [2; 20],
            nonce: u64::MAX,
            r: [3; 4],
            s: [4; 4],
            y_parity: parity,
        }
    }

    fn empty_input() -> Bytes {
        static OPS: Vtable = Vtable {
            clone: |_, _, _| unreachable!(),
            to_vec: |_, _, _| unreachable!(),
            to_mut: |_, _, _| unreachable!(),
            is_unique: |_| unreachable!(),
            drop: |_, _, len| assert_eq!(len, 0),
        };
        Bytes {
            ptr: std::ptr::null(),
            len: 0,
            data: AtomicPtr::default(),
            vtable: &OPS,
        }
    }

    #[test]
    fn wire_preserves_fees_nonce_and_lists() {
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
            authorization_list: vec![authorization(255)],
            input: empty_input(),
        };
        let Wire::Eip7702(w) = wire(Input::Eip7702(tx)) else {
            panic!()
        };
        assert_eq!((w.chain_id, w.nonce, w.gas_limit), (1, u64::MAX, 2));
        assert_eq!(
            (w.max_fee_per_gas, w.max_priority_fee_per_gas),
            (u128::MAX, 3)
        );
        assert_eq!((w.to, w.value), ([4; 20], [5; 4]));
        assert_eq!(w.access_list.0[0].keys, [[7; 32]]);
        assert_eq!(w.authorization_list[0].y_parity, 255);
    }

    #[test]
    fn authorization_narrowing_and_order() {
        let list = authorization_list_wire(vec![authorization(0), authorization(255)]);
        assert_eq!((list[0].y_parity, list[1].y_parity), (0, 255));
        assert_eq!(
            (list[1].nonce, list[1].r, list[1].s),
            (u64::MAX, [3; 4], [4; 4])
        );
    }

    #[test]
    #[should_panic]
    fn parity_overflow() {
        authorization_list_wire(vec![authorization(256)]);
    }
}
