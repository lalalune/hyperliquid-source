//! The same instances compiled in one crate together with the node's Action serializer, whose many modules make
//! rustc merge codegen units the way it does in a large crate.
use node115_alt_trading_action_serialize::Action;

#[global_allocator]
static A: jem_abi::Jemalloc = jem_abi::Jemalloc;

fn action(a: &Action) -> Option<Vec<u8>> {
    rmp_serde::to_vec_named(a).ok()
}

fn main() {
    std::hint::black_box(action as fn(&_) -> _);
    if std::env::args().len() < 2 {
        return;
    }
    p20_rmp_n0::body::<()>();
    p20_rmp_lists::body::<()>();
    p20_rmp_maps_flat::body::<()>();
    p20_rmp_maps_more::body::<()>();
    p20_rmp_maps_plain::body::<()>();
    p20_rmp_sets::body::<()>();
    p20_rmp_trees::body::<()>();
}
