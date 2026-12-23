use super::*;
// Typed external leaf boundaries. IDs discriminate the visitor/constructor
// pairs independently of storage size.
#[cfg_attr(test, derive(Default))]
#[repr(transparent)]
pub(crate) struct Leaf<const ID: usize, T>(T);

#[repr(transparent)]
pub(crate) struct Owned<const ID: usize, const N: usize>([u64; N]);

#[cfg(not(test))]
unsafe extern "Rust" {
    safe fn apply_leaf(id: usize, data: *const (), out: &mut Node) -> Status;
    safe fn empty_leaf(id: usize, data: *const ()) -> Node;
    safe fn release_leaf(id: usize, data: *mut ());
}

impl<const ID: usize, T: Sync> RootInput<Sink> for Leaf<ID, T> {
    fn visit(&self, out: &mut Node) -> Status {
        apply_leaf(ID, (&raw const *self).cast(), out)
    }
    fn create(&self) -> Node {
        empty_leaf(ID, (&raw const *self).cast())
    }
}

impl<const ID: usize, const N: usize> Drop for Owned<ID, N> {
    fn drop(&mut self) {
        #[cfg(not(test))]
        release_leaf(ID, (&raw mut *self).cast());
    }
}
pub(crate) type Container<const ID: usize, const N: usize> = Leaf<ID, Owned<ID, N>>;

// Each field is its own source slice. A repeated type still occupies its own
// destination slot. The count for the constructor comes from the same list.
macro_rules! projected {
    ($ty:ty, $visit:literal, $ctor:literal, $($member:ident),+) => {
        impl RootInput<Sink> for $ty {
            #[unsafe(export_name = $visit)]
            fn visit(&self, out: &mut Node) -> Status {
                serial(out, [$( &[&self.$member] ),+])
            }
            #[unsafe(export_name = $ctor)]
            fn create(&self) -> Node {
                Node::children::<{[$(stringify!($member)),+].len()}>()
            }
        }
    }
}

#[cfg_attr(test, derive(Default))]
#[repr(C)]
pub struct Context {
    tx_index: Leaf<4, [u64; 2]>,
    hardfork_height: Leaf<1, u64>,
    hardfork: Leaf<2, [u64; 2]>,
    height: Leaf<1, u64>,
    round: Leaf<5, u64>,
    next_oid: Leaf<1, u64>,
    next_lid: Leaf<1, u64>,
    next_twap_id: Leaf<1, u64>,
    system_nonce: Leaf<7, u64>,
    mac: Leaf<8, u64>,
    time: Leaf<6, [u32; 3]>,
    prev_time: Leaf<6, [u32; 3]>,
    use_system_nonce: Leaf<9, u8>,
}

projected!(
    Context,
    "visit_context",
    "init_context",
    hardfork_height,
    hardfork,
    height,
    tx_index,
    round,
    time,
    prev_time,
    next_oid,
    next_lid,
    next_twap_id,
    system_nonce,
    use_system_nonce,
    mac
);

#[cfg_attr(test, derive(Default))]
#[repr(C)]
pub struct SpotClearinghouse {
    option: Leaf<16, [u64; 2]>,
    meta: SpotMeta,
    user_states: Container<11, 9>,
    soh: Container<23, 35>,
    by_date: Container<12, 4>,
    by_id: Container<13, 4>,
    map_a: Container<14, 4>,
    map_b: Container<14, 4>,
    address_map: Container<18, 4>,
    id_to_address: Container<21, 4>,
    address_to_set: Container<22, 4>,
    timed: Leaf<19, [u64; 3]>,
    address_set: Container<17, 3>,
    pair: Leaf<20, [u64; 2]>,
}

projected!(
    SpotClearinghouse,
    "visit_spot",
    "init_spot",
    meta,
    user_states,
    by_date,
    by_id,
    map_a,
    map_b,
    option,
    address_set,
    address_map,
    timed,
    pair,
    id_to_address,
    address_to_set,
    soh
);

#[cfg_attr(test, derive(Default))]
#[repr(C)]
pub struct SpotMeta {
    dated: Container<30, 3>,
    rows: Container<31, 3>,
    ids: Container<33, 3>,
    nested: MetaChild,
    by_address: Container<43, 9>,
    token_lookup: Container<32, 4>,
    units: Container<35, 4>,
    names: Container<37, 4>,
    times: Container<38, 4>,
    modes: Container<40, 4>,
    pairs: Container<42, 4>,
    set_a: Container<36, 3>,
    set_b: Container<36, 3>,
    flag: Leaf<34, u8>,
}

projected!(
    SpotMeta,
    "visit_meta",
    "init_meta",
    dated,
    rows,
    token_lookup,
    ids,
    flag,
    units,
    set_a,
    names,
    times,
    set_b,
    modes,
    nested,
    pairs,
    by_address
);

#[cfg_attr(test, derive(Default))]
#[repr(C)]
pub struct MetaChild {
    table_a: Container<67, 9>,
    table_b: Container<68, 9>,
    table_c: Container<69, 9>,
    table_d: Container<70, 9>,
    optional: Container<64, 4>,
    by_id: Container<65, 4>,
    x0: Leaf<50, u64>,
    x1: Leaf<51, u64>,
    value: Leaf<52, f64>,
    x4: Leaf<54, u64>,
    x5: Leaf<54, u64>,
    x7: Leaf<54, u64>,
    x8: Leaf<54, u64>,
    x9: Leaf<54, u64>,
    x10: Leaf<54, u64>,
    x11: Leaf<54, u64>,
    x12: Leaf<54, u64>,
    ids: Container<36, 3>,
    flag_a: Leaf<34, u8>,
    flag_b: Leaf<34, u8>,
    flag_c: Leaf<34, u8>,
}

projected!(
    MetaChild,
    "visit_child",
    "init_child",
    x0,
    x1,
    value,
    flag_a,
    x4,
    x5,
    flag_b,
    x7,
    x8,
    x9,
    x10,
    x11,
    x12,
    flag_c,
    optional,
    by_id,
    ids,
    table_a,
    table_b,
    table_c,
    table_d
);

#[cfg_attr(test, derive(Default))]
#[repr(C)]
pub struct FeeTracker {
    parameters: Container<80, 22>,
    rows: Container<82, 9>,
    values: Container<83, 4>,
    names: Container<84, 4>,
    nested: Container<88, 4>,
    address_set: Container<17, 3>,
    counter: Leaf<85, u64>,
    first: Leaf<86, u64>,
    second: Leaf<87, u64>,
    flag: Leaf<34, u8>,
}

projected!(
    FeeTracker,
    "visit_fees",
    "init_fees",
    parameters,
    address_set,
    rows,
    values,
    names,
    counter,
    first,
    second,
    nested,
    flag
);

#[cfg(test)]
use super::tests::{apply_leaf, empty_leaf};

#[cfg(test)]
impl<const ID: usize, const N: usize> Default for Owned<ID, N> {
    fn default() -> Self {
        Self([0; N])
    }
}
