// SPDX-License-Identifier: MIT
pub fn extra() {
    use json_struct_readers::{ReferenceOracleConfigChange, ReferenceOracleKey};
    type Iter =
        std::collections::btree_map::IntoIter<ReferenceOracleKey, ReferenceOracleConfigChange>;
    std::hint::black_box(Iter::next as *const ());
    use json_struct_readers::ReferenceOracleConfigs;
    std::hint::black_box(
        <ReferenceOracleConfigs as serde::Deserialize<'static>>::deserialize::<
            &'static mut crate::Reader,
        > as fn(_) -> _,
    );
}
