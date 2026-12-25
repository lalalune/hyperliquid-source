// Preserve a second concrete reference to the owning iterator, following
// the archive row cleanup probe. Neither the pointer nor the probe is run.
mod retain {
    use crate::evm::{L1Map, ReadPrecompileInput as Input, ReadPrecompileResult as Output};
    use alloy_primitives::Address;
    use std::{collections::btree_map::IntoIter, ptr::drop_in_place as release};

    type Inner = L1Map<Input, Output>;

    #[no_mangle]
    pub fn release_roots() {
        std::hint::black_box([release::<IntoIter<Address, Inner>> as *const ()]);
    }
}
