//! Retain the drop functions used on the two signed conversion unwind paths.
use evm_signed_wire::*;
use std::ptr::drop_in_place;

#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

type Destructor<T> = unsafe fn(*mut T);

// The forward and reverse conversions can unwind after taking ownership
// of either the signed envelope payload or its inner transaction.
macro_rules! cleanup {
    ($name:ident, $tx:ty) => {
        #[no_mangle]
        pub fn $name() -> (Destructor<Signed<$tx>>, Destructor<$tx>) {
            (drop_in_place, drop_in_place)
        }
    };
}

cleanup!(legacy, TxLegacy);
cleanup!(access_list, TxEip2930);
cleanup!(dynamic_fee, TxEip1559);
cleanup!(blob, TxEip4844);
cleanup!(authorization, TxEip7702);

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};
    use std::sync::OnceLock;

    #[test]
    fn cache_state_words() {
        // The atomic state follows 32 storage bytes in this toolchain.
        assert_eq!(size_of::<OnceLock<[u8; 32]>>(), 36);
        assert_eq!(
            [
                offset_of!(Signed<TxLegacy>, hash),
                offset_of!(Signed<TxEip2930>, hash),
                offset_of!(Signed<TxEip1559>, hash),
                offset_of!(Signed<TxEip4844>, hash),
                offset_of!(Signed<TxEip7702>, hash),
            ]
            .map(|offset| offset + 32),
            [0xf8, 0x108, 0x118, 0x138, 0x128],
        );
    }

    #[test]
    fn nested_allocations() {
        assert_eq!(size_of::<AccessListItem>(), 48);
        assert_eq!(size_of::<SignedAuthorization>(), 136);
        assert_eq!(offset_of!(TxEip2930, access_list), 0x68);
        assert_eq!(offset_of!(TxEip1559, access_list), 0x78);
        assert_eq!(offset_of!(TxEip4844, blob_versioned_hashes), 0xA0);
        assert_eq!(offset_of!(TxEip7702, authorization_list), 0x90);
    }
}
