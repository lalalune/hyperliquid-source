// SPDX-License-Identifier: MIT
pub fn extra() {
    use json_struct_readers::History;
    std::hint::black_box(json_struct_readers::append as *const ());
    std::hint::black_box(
        <History as serde::Deserialize<'static>>::deserialize::<&'static mut crate::Reader>
            as fn(_) -> _,
    );
}
