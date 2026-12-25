// A no-execution type exercise. Keep the owning collections distinct
// from their iterator and slice destructors, as in the row release study.
mod retain {
    use crate::evm::{Receipt, SystemTx, L1Map, ReadPrecompileInput as Input,
                     ReadPrecompileResult as Output, BlockAndReceipts};
    use crate::projection::TransactionRecord;
    use alloy_primitives::Address;
    use alloy_consensus::{BlockBody, Header};
    use std::{ptr::drop_in_place as release, collections::btree_map::IntoIter};
    type Inner = L1Map<Input, Output>;
    #[no_mangle]
    pub fn release_roots() {
        std::hint::black_box([
            release::<Vec<Receipt>> as *const (),
            release::<IntoIter<Address, Inner>> as *const (),
            release::<[(Address, Inner)]> as *const (),
            release::<L1Map<Address, Inner>> as *const (),
            release::<IntoIter<Input, Output>> as *const (),
            release::<[(Input, Output)]> as *const (),
            release::<BlockBody<TransactionRecord>> as *const (),
            release::<Vec<TransactionRecord>> as *const (),
            release::<Vec<Header>> as *const (),
            release::<SystemTx> as *const (),
            release::<crate::Entries<SystemTx>> as *const (),
            release::<Receipt> as *const (),
            release::<BlockAndReceipts> as *const (),
            release::<Vec<BlockAndReceipts>> as *const (),
            release::<Vec<(u64, BlockAndReceipts)>> as *const (),
        ]);
    }
}

impl<T: serde::Serialize> serde::Serialize for Entries<T> {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Self::write(s, self)
    }
}

impl<T: serde::Serialize> Entries<T> {
    #[inline(never)]
    fn write<S: serde::Serializer>(s: S, entries: &Self) -> Result<S::Ok, S::Error> {
        s.collect_seq(entries.0.iter().map(|t| &**t))
    }
}
