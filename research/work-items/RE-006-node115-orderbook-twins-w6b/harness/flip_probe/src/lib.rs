//! ThinLTO cdylib probe for `0x22f6d50`. Compiled with `-C linker=true`, never run. MIT.
#[global_allocator]
static ALLOC: jem::Jemalloc = jem::Jemalloc;

#[no_mangle]
pub static KEEP_FLIP: fn(
    &book::Pair<l1_flip::flip::WalkSide>,
    &l1_flip::flip::Trade,
    &mut std::collections::BTreeSet<l1_flip::qtys::User>,
) -> book::Pair<l1_flip::qtys::User> = l1_flip::flip::call_emap;
