pub fn oracle_extra() {
    use json_struct_readers::{ReferenceOracle, Time};
    use std::collections::btree_map::IntoIter;
    std::hint::black_box(
        <ReferenceOracle as serde::Deserialize<'static>>::deserialize::<&'static mut crate::Reader>
            as fn(_) -> _,
    );
    std::hint::black_box(IntoIter::<[u8; 20], Time>::next as *const ());
}
